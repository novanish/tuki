// The optional Node Streams descriptor installs the factory during bootstrap.
let factory: ((fd: number) => any) | undefined;
const streams: any[] = [undefined, undefined, undefined];
const writers: any[] = [undefined, undefined, undefined];

export function registerStdioFactory(create: (fd: number) => any): void {
    factory = create;
}

export function getStdio(fd: number): any {
    if (factory === undefined) return undefined;
    if (streams[fd] === undefined) {
        const stream = factory(fd);
        streams[fd] = stream;
        writers[fd] = {
            __proto__: null,
            write: stream.write,
            implementation: stream._write,
            writev: stream._writev,
        };
    }
    return streams[fd];
}

// Host diagnostic presentation must not intercept application-replaced streams.
export function isDefaultStdio(fd: number, stream: any): boolean {
    return (
        stream !== undefined &&
        stream === streams[fd] &&
        stream.write === writers[fd].write &&
        stream._write === writers[fd].implementation &&
        stream._writev === writers[fd].writev &&
        stream.writableLength === 0 &&
        stream.writableCorked === 0 &&
        !stream.destroyed
    );
}

/** The stream for `fd` if the process already created it. Never creates one. */
export function peekStdio(fd: number): any {
    return streams[fd];
}

let warningWriter: ((message: string) => void) | undefined;

/** Node prints warnings with the global console's error(), which the console extension provides. */
export function registerWarningWriter(writer: (message: string) => void): void {
    warningWriter = writer;
}

export function getWarningWriter(): ((message: string) => void) | undefined {
    return warningWriter;
}
