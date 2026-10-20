# NotifiApp Transport

Транспортний рівень екосистеми NotifiApp.
Він переносить байти між клієнтом і сервером і нічого не знає про типи протоколу.
Специфікація — [docs/refactor/TRANSPORT_V2_SPEC.md](../docs/refactor/TRANSPORT_V2_SPEC.md).

## Можливості

- WebSocket: нативний `tokio-tungstenite` і браузерний `gloo-net` (`wasm32-unknown-unknown`).
- Noise XX (`Noise_XX_25519_ChaChaPoly_BLAKE2b`) з постійним ключем пристрою на кожен профіль сервера.
- Закріплення ключа сервера (TOFU) і відбиток ключа для показу людині.
- Автентифікація: відомий ключ пристрою — без пароля; невідомий — логін і пароль один раз.
- Шматки по 16 КіБ з 8-байтним заголовком; збирання з чергуванням шматків різних повідомлень.
- WFQ на рівні шматків (8 / 4 / 2 / 1), керувальні кадри поза чергою.
- Вікно керування потоком для `Stream` / `Bulk` (`WindowUpdate`): великі передачі не затримують звичайні запити в буферах сокетів.
- Обмежені черги зі зворотним тиском замість мовчазного відкидання.
- Окремі задачі читання і запису; heartbeat з вимірюванням RTT.
- Потокові відповіді та скасування запитів (`Cancel`).
- Профіль сервера з кількома адресами, пріоритет локальної мережі, підказки мережі від застосунку.
- Перемикання адрес без розриву (нове з'єднання → перенесення запитів → закриття старого).

## Фічі

| Фіча | За замовчуванням | Призначення |
|---|---|---|
| `ws` | так | WebSocket-клієнт; вмикає `crypto` |
| `crypto` | так | Noise XX, ключі, відбитки, сховища ключів |
| `server` | ні | Серверна частина (`accept`), лише нативно |
| `insecure-plain` | ні | Канал без шифрування, лише для тестів |

## Використання

Клієнт:

```rust,ignore
let config = ClientConfig::new("NOTIFI_APP", PROTOCOL_VERSION)?;
let client = TransportClient::new(config, Arc::new(MyAuth), Arc::new(FileKeyStore::new(dir)));
client.set_profile(profile)?;
client.network_changed(NetworkHint::Wifi { ssid: Some("Home".into()) });

let mut events = client.connection_events();
let response = client.request(bytes, Priority::Normal).await?;
```

Сервер:

```rust,ignore
let config = Arc::new(ServerConfig::new("NOTIFI_APP", PROTOCOL_VERSION, server_keypair)?);
let mut conn = notifiapp_transport::accept(ws, config, auth).await?;
while let Some(msg) = conn.incoming.recv().await {
    if let Incoming::Request { id, payload, .. } = msg {
        conn.handle.respond(id, process(payload).await).await?;
    }
}
```

## Обмеження

- `flow_window` — верхня межа вікна `Stream` / `Bulk`; швидкість обмежена `вікно / RTT`.
- Фактичне вікно адаптивне (як LEDBAT, RFC 6817): росте, поки RTT близький до мінімального, і зменшується, коли черга на шляху додає понад 30 мс.
- Так масові завантаження поступаються `Normal` / `RealTime` і стороннім потокам (WebRTC), а не заповнюють буфери.
- Нижня межа вікна — 32 КіБ (або один шматок); при затримці понад ціль `Bulk` сповільнюється до `32 КіБ / RTT`.
- За замовчуванням 512 КіБ: ~5 МБ/с при RTT 100 мс без черги.

## Структура

- [src/lib.rs](src/lib.rs) — публічне API та реекспорти.
- [src/runtime.rs](src/runtime.rs) — `spawn` / `sleep` / `timeout` / `Instant` для native і WASM.
- [src/error.rs](src/error.rs) — `TransportError`.
- [src/auth.rs](src/auth.rs) — трейти `ClientAuth` / `ServerAuth`, `AuthDecision`.
- [src/frame/](src/frame/) — заголовок шматка, розбиття і збирання повідомлень, коди `Error` / `Close`.
- [src/crypto/](src/crypto/) — Noise XX, `Keypair`, `PublicKey`, `fingerprint`, `KeyStore`.
- [src/mux/](src/mux/) — WFQ над шматками, обмежені черги, керувальні кадри.
- [src/link/](src/link/) — WebSocket native / wasm за спільним трейтом `Link`.
- [src/connection/](src/connection/) — встановлене з'єднання: читання, запис, heartbeat, RTT.
- [src/client/](src/client/) — `TransportClient`, профіль, вибір адреси, перемикання, стан.
- [src/server/](src/server/) — `accept`, `ServerConnection`, `ConnectionHandle`.

## Перевірка

```sh
cargo test --features server
cargo clippy --all-targets --features server,insecure-plain -- -D warnings
cargo build --target wasm32-unknown-unknown --no-default-features --features ws,crypto
```
