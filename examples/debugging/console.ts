interface Result {
    request: number;
    values: number[];
}

const retained = new Map<string, Uint8Array>();
let requests = 0;

async function req(): Promise<Result> {
    await new Promise<void>((resolve) => setTimeout(resolve, 50));

    const data = { request: ++requests, values: [7, 14, 21] };
    retained.set(`request-${requests}`, new Uint8Array(64 * 1024));
    sessionStorage.setItem('requests', String(requests));
    console.log('Request completed:', data);

    return data;
}

const timer = setInterval(() => {}, 1000);
Object.assign(globalThis, {
    req,
    inspectorDemo: {
        retained,
        stop: () => clearInterval(timer),
    },
});

console.log('Run await req() in the Firefox console.');
