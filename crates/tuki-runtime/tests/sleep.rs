use std::time::{Duration, Instant};

use tuki_runtime::{Tuki, permissions::PermissionsContainer};

mod support;

#[tokio::test]
async fn sleeps_work_without_timer_extensions_or_permissions_and_keep_the_runtime_alive() {
    let mut runtime = Tuki::builder()
        .extension(tuki_runtime_api::init())
        .permissions(PermissionsContainer::builder().build())
        .build()
        .unwrap();
    let start = Instant::now();

    runtime
        .execute_main(
            r#"
        import Tuki from 'tuki:runtime';
        if (typeof setTimeout !== 'undefined') throw Error('Timer extension was installed');
        Tuki.sleepSync(2);
        Tuki.sleep(8).then(() => { globalThis.completed = true; });
    "#,
            Some("native-sleep.mjs"),
        )
        .await
        .unwrap();

    assert!(start.elapsed() >= Duration::from_millis(9));
    runtime.execute_main("if (globalThis.completed !== true) throw Error('Sleep did not keep the runtime alive');", None)
        .await.unwrap();
}

#[tokio::test]
async fn cancelled_execution_discards_pending_native_sleeps() {
    let mut runtime = Tuki::builder()
        .extension(tuki_runtime_api::init())
        .build()
        .unwrap();

    let result = tokio::time::timeout(
        Duration::from_millis(10),
        runtime.execute_main(
            r#"
        import Tuki from 'tuki:runtime';
        globalThis.completed = false;
        await Tuki.sleep(2147483647);
        globalThis.completed = true;
    "#,
            Some("cancelled-sleep.mjs"),
        ),
    )
    .await;

    assert!(result.is_err());
    runtime
        .execute_main(
            "if (globalThis.completed) throw Error('Cancelled sleep completed');",
            None,
        )
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn workers_inherit_stack_configuration_and_terminate_with_pending_sleeps() {
    use std::sync::{Arc, Mutex};
    use tuki_runtime::permissions::{
        PermissionDecision, PermissionDescriptor, PermissionKind, PermissionPrompter,
        PermissionRequest,
    };

    struct Capture(Arc<Mutex<Vec<PermissionRequest>>>);
    impl PermissionPrompter for Capture {
        fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
            self.0.lock().unwrap().push(request.clone());
            PermissionDecision::Allow
        }
    }

    let fixture = support::Fixture::new();
    fixture.write(
        "worker.mjs",
        r#"
        import { parentPort } from 'node:worker_threads';
        import Tuki from 'tuki:runtime';
        const limit = Error.stackTraceLimit;
        Error.stackTraceLimit = 0;
        function readEnvironment() { return process.env.WORKER_TEST; }
        readEnvironment();
        parentPort.postMessage(limit);
        await Tuki.sleep(2147483647);
        throw Error('Terminated worker resumed its sleep');
    "#,
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::category(PermissionKind::Worker))
        .prompter(Capture(requests.clone()))
        .build();
    let mut runtime = tuki_runtime::builder()
        .permissions(policy)
        .stack_trace_limit(20)
        .permission_stack_trace_limit(1)
        .build()
        .unwrap();

    fixture
        .run_entry(
            &mut runtime,
            "main.mjs",
            r#"
        import { Worker } from 'node:worker_threads';
        const worker = new Worker(new URL('./worker.mjs', import.meta.url));
        const limit = await new Promise((resolve, reject) => {
            worker.once('message', resolve);
            worker.once('error', reject);
        });
        equal(limit, 20);
        await worker.terminate();
    "#,
        )
        .await
        .unwrap();

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].descriptor.resource().as_deref(),
        Some("WORKER_TEST")
    );
    assert!(requests[0].worker_id.is_some());
    assert!(requests[0].runtime_id.is_some());
    assert_eq!(requests[0].stack.len(), 1);
    assert_eq!(
        requests[0].stack[0].function.as_deref(),
        Some("readEnvironment")
    );
}
