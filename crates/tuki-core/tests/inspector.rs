use std::net::{TcpListener, TcpStream};
use tuki_core::{Tuki, inspector::InspectorOptions};

#[tokio::test(flavor = "current_thread")]
async fn inspector_lifetimes_are_independent_of_extensions_and_other_runtimes() {
    let mut first = Tuki::new().unwrap();
    let mut second = Tuki::new().unwrap();
    let options = InspectorOptions {
        port: 0,
        ..InspectorOptions::default()
    };

    let first_address = first.start_inspector(options.clone()).unwrap();
    let second_address = second.start_inspector(options).unwrap();
    assert_ne!(first_address, second_address);
    assert!(first.start_inspector(InspectorOptions::default()).is_err());

    let first_client = TcpStream::connect(first_address).unwrap();
    let second_client = TcpStream::connect(second_address).unwrap();
    first
        .execute_main("globalThis.value = 1;", Some("first.mjs"))
        .await
        .unwrap();
    second
        .execute_main("globalThis.value = 2;", Some("second.mjs"))
        .await
        .unwrap();

    first.stop_inspector();
    let first_port = TcpListener::bind(first_address).unwrap();
    first
        .execute_main(
            "debugger; if (value !== 1) throw new Error('wrong VM');",
            Some("first-again.mjs"),
        )
        .await
        .unwrap();
    second
        .execute_main(
            "if (value !== 2) throw new Error('wrong VM');",
            Some("second-again.mjs"),
        )
        .await
        .unwrap();

    drop(second);
    let second_port = TcpListener::bind(second_address).unwrap();
    drop((first_client, second_client, first_port, second_port));
}
