//! Client and server configurations refuse the same bad names and limits.

use pv_link::frame::{MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use pv_link::{ClientConfig, Keypair, ServerConfig, TransportError};

fn refused(result: Result<(), TransportError>) -> bool {
    matches!(result, Err(TransportError::InvalidConfig(_)))
}

#[test]
fn bad_protocol_names_and_versions_are_refused() -> Result<(), TransportError> {
    let key = Keypair::generate()?;
    for (name, version) in [
        ("", "1"),
        ("MY APP", "1"),
        ("MY_APP", ""),
        ("MY_APP", "1/2"),
    ] {
        assert!(
            refused(ClientConfig::new(name, version).map(drop)),
            "{name:?} {version:?}"
        );
        assert!(
            refused(ServerConfig::new(name, version, key.clone()).map(drop)),
            "{name:?} {version:?}"
        );
    }
    assert!(ClientConfig::new("my.app-2_x", "1.0").is_ok());
    assert!(ServerConfig::new("my.app-2_x", "1.0", key).is_ok());
    Ok(())
}

#[test]
fn chunk_size_and_message_limits_are_checked() -> Result<(), TransportError> {
    let mut client = ClientConfig::new("MY_APP", "1")?;
    let mut server = ServerConfig::new("MY_APP", "1", Keypair::generate()?)?;
    let min_chunk = MIN_CHUNK_SIZE as usize;
    for chunk in [0, min_chunk - 1, MAX_CHUNK_SIZE + 1] {
        client.chunk_size = chunk;
        server.chunk_size = chunk;
        assert!(refused(client.validate()), "chunk {chunk}");
        assert!(refused(server.validate()), "chunk {chunk}");
    }
    for chunk in [min_chunk, MAX_CHUNK_SIZE] {
        client.chunk_size = chunk;
        server.chunk_size = chunk;
        assert!(client.validate().is_ok(), "chunk {chunk}");
        assert!(server.validate().is_ok(), "chunk {chunk}");
    }

    client.max_message_size = 0;
    server.max_message_size = 0;
    assert!(refused(client.validate()));
    assert!(refused(server.validate()));
    client.max_message_size = 1;
    server.max_message_size = 1;
    client.max_partial_messages = 0;
    server.max_partial_messages = 0;
    assert!(refused(client.validate()));
    assert!(refused(server.validate()));
    Ok(())
}
