# Документація для агентів (NotifiApp Transport)

Технічний опис транспортного рівня v2.
Повна специфікація — [docs/refactor/TRANSPORT_V2_SPEC.md](../docs/refactor/TRANSPORT_V2_SPEC.md).

## 1. Межі

- Transport переносить непрозорі `Vec<u8>`; серіалізація доменних типів — у `notifiapp-protocol-core`.
- Transport відповідає за з'єднання, шифрування, автентифікацію сторін ключами, шматки, пріоритети, heartbeat, вибір і перемикання адрес, стан.
- Підписки, сесії підписок і бізнес-логіка входу за паролем — на верхніх рівнях.

## 2. Встановлення з'єднання

- Текст `"{NAME} {VERSION}"` → `PROTOCOL_ACCEPTED` або `PROTOCOL_REJECTED {server_version}` ([src/connection/setup.rs](src/connection/setup.rs)).
- Noise XX з постійним ключем пристрою (клієнт) і ключем сервера; після handshake стани розділяються на `NoiseSender` / `NoiseReceiver` з окремими лічильниками nonce ([src/crypto/noise.rs](src/crypto/noise.rs)).
- Автентифікація — шматки `Auth` з кодом у першому байті ([src/auth.rs](src/auth.rs)): клієнт `Hello` / `Credentials`, сервер `Accepted` / `CredentialsRequired` / `Rejected`.
- `ClientAuth::credentials()` не має чекати введення користувача: `None` → стан `Unauthorized` до `provide_credentials()`.

## 3. Шматки та збирання

- Заголовок 8 байт: `kind`, `flags` (FIN), `priority`, `reserved`, `id: u32` LE ([src/frame/header.rs](src/frame/header.rs)).
- Ключ збирання — `(kind, priority, id)`: усередині одного рівня шматки повідомлень не чергуються, тому події з `id = 0` різних пріоритетів не змішуються ([src/frame/reassembly.rs](src/frame/reassembly.rs)).
- Перевищення `max_message_size` → `TooLarge` один раз, решта шматків відкидається; сервер відповідає кадром `Error`.
- Перевищення `max_partial_messages` або багатошматковий керувальний кадр — фатальна помилка з'єднання.

## 4. Mux

- Повідомлення стоять у черзі свого рівня цілими і ріжуться на шматки під час відправки ([src/mux/mod.rs](src/mux/mod.rs)).
- WFQ обирає рівень для кожного шматка за кредитами 8 / 4 / 2 / 1.
- Ємність рівня рахується в шматках; порожній рівень приймає повідомлення будь-якого розміру, щоб не було взаємоблокування.
- `send` чекає місця, `try_send` повертає `BufferFull`.
- Керувальні кадри (`Ping`, `Pong`, `Cancel`, `Close`, `Auth`) — окрема черга, найперша; за нею — накопичений `WindowUpdate`.
- `Stream` / `Bulk` обмежені вікном: рівень не обирається WFQ, поки непідтверджених байтів забагато.
- Вікно адаптивне (`src/mux/delay.rs`): RTT вимірюється від запису шматка до `WindowUpdate`, базова затримка — мінімум за ~1 хв, ціль черги 30 мс, межі `[32 КіБ, flow_window]`.
- Читач підтверджує байти `Stream` / `Bulk` одразу після розшифрування (`Mux::record_received`), повільного споживача стримує обмежений вхідний канал.
- Вхідний `WindowUpdate` → `Mux::release`; підтвердження більше за байти в дорозі — порушення протоколу.

## 5. З'єднання

- `Core::start` запускає три задачі: запис, читання, heartbeat ([src/connection/core.rs](src/connection/core.rs)).
- Читання доставляє зібрані повідомлення в обмежений канал і чекає місця — зворотний тиск на сокет.
- `close(reason)` спершу відправляє чергу, потім кадр `Close`; якщо пір не читає — примусове закриття через `heartbeat_timeout`, і writer теж завершується (сокет не висить).
- Heartbeat рахує живим лише прочитаний трафік: якщо споживач не забирає вхідні повідомлення довше `heartbeat_interval + heartbeat_timeout`, з'єднання закривається з `Timeout` і клієнт перепідключається (навмисно — відновлення після завислого обробника).
- Клієнт вимикає Nagle (`TCP_NODELAY`); сервери мають робити те саме (`ListenerExt::tap_io`), інакше кожне дрібне повідомлення після іншого чекає ~40 мс через затримане ACK.
- Одне WebSocket-повідомлення — не більше `MAX_LINK_MESSAGE` (65535 байт); клієнт обмежує вхідні, сервери мають викликати `max_message_size` / `max_frame_size` на `WebSocketUpgrade`.
- Вхідний `Close` зберігає причину (`CloseInfo { reason, by_peer }`).

## 6. Клієнт

- `TransportClient` — публічна ручка; фонова задача `Supervisor` керує з'єднаннями ([src/client/supervisor.rs](src/client/supervisor.rs)).
- Порядок адрес: `Local` зі збігом SSID → `Remote` → решта `Local`; `Dev` — лише через `forced_endpoint` ([src/client/profile.rs](src/client/profile.rs)).
- Цикл перебору адрес → при невдачі пауза `backoff` → новий цикл; `network_changed` скидає паузу.
- Онлайн і кращою стала інша адреса → фонове підключення; успіх → нове з'єднання активне, старе дозавершує запити (`drain_timeout`).
- Онлайн не на найкращій адресі (наприклад, `Remote` вдома після пропущеного `Local`) → фонова спроба кращих адрес кожні `upgrade_interval` (типово 2 хв; 0 — вимкнено).
- Перехід на мобільну мережу з `Local` → старе з'єднання закривається одразу, без очікування heartbeat.
- З'єднання, що прожило менше 10 с, вважається невдалою спробою (захист від циклу швидких перепідключень).
- Запити прив'язані до з'єднання, яким відправлені ([src/client/conn.rs](src/client/conn.rs)); знищення future або таймаут → `Cancel`.
- Результат потокової відповіді йде окремим `oneshot` після всіх елементів: `ResponseStream::next` повертає `None` лише після `StreamEnd` без помилки, обрив з'єднання — `Err(ConnectionLost)` навіть при повному буфері.
- `set_profile` з тим самим профілем і щойно вивченим ключем сервера не перепідключає.

## 7. Сервер

- `accept(ws, config, auth)` виконує handshake і повертає `ServerConnection { id, peer_key, auth_payload, handle, incoming }` ([src/server/mod.rs](src/server/mod.rs)).
- Відповідь успадковує пріоритет запиту (таблиця `inflight` у `ConnectionHandle`).
- Знищення `IncomingReceiver` закриває з'єднання.
- Закриття попереднього з'єднання того самого пристрою (`CloseReason::Replaced`) робить код сервера за `peer_key`.
- WFQ впорядковує шматки лише до запису в сокет; обсяг `Stream` / `Bulk` у буферах ядра обмежує вікно керування потоком (тести `bulk_stream_does_not_block_normal`, `tiny_flow_window_still_completes_stream`).
