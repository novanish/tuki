// Private bridge for the Rust embedding API. Bodies use the existing Streams algorithms.
import { primordials } from 'tuki:core/primordials';
import { bodyStream, isBodyUnusable } from 'tuki:fetch/body';
import { headersRecord, createHeaders } from 'tuki:fetch/headers';
import { Request, requestForFetch, responseForHttp } from 'tuki:fetch/interfaces';
import { embeddedRequestBody } from 'tuki:fetch/ops';
import {
    abortNativeReadableStream,
    acquireDefaultReader,
    cancelDefaultReader,
    createNativeReadableStream,
    readDefaultReader,
    releaseDefaultReader,
} from 'tuki:streams/private';
import type { ReadableStreamDefaultReader } from 'tuki:streams/interfaces';

const { ArrayBufferIsView, PromiseResolve, ReflectApply, TypeError, TypedArrayTag } = primordials;

export async function dispatchEmbeddedFetch(
    receiver: unknown,
    handler: (request: Request) => unknown,
    url: string,
    method: string,
    names: string[],
    values: string[],
    input: unknown,
) {
    const requestStream =
        input === null || ArrayBufferIsView(input)
            ? null
            : createNativeReadableStream(embeddedRequestBody(input));
    let reader: ReadableStreamDefaultReader | null = null;

    function finishRequest(): void {
        if (requestStream !== null) {
            abortNativeReadableStream(requestStream, new TypeError('Fetch dispatch finished'));
        }
    }

    function releaseReader(): void {
        if (reader !== null) {
            releaseDefaultReader(reader);
            reader = null;
        }
    }

    try {
        // The constructor validates URL, method and body. HTTP metadata was validated by Rust.
        const request = new Request(url, {
            __proto__: null,
            method,
            body: requestStream ?? input,
            duplex: 'half',
        });
        requestForFetch(request).headers = createHeaders('immutable', names, values);

        const response = await ReflectApply(handler, receiver, [request]);
        const state = responseForHttp(response);

        if (state.status < 200 || state.status > 599) {
            throw new TypeError('Invalid HTTP response');
        }

        if (isBodyUnusable(state.body)) {
            throw new TypeError('Response body is disturbed or locked');
        }

        const headers = headersRecord(state.headers);
        const responseNames: string[] = [];
        const responseValues: string[] = [];

        for (let index = 0; index < headers.names.length; index++) {
            responseNames[index] = headers.names[index];
            responseValues[index] = headers.values[index];
        }

        if (state.body !== null) {
            reader = acquireDefaultReader(bodyStream(state.body));
        }

        return {
            __proto__: null,
            status: state.status,
            names: responseNames,
            values: responseValues,
            async read() {
                if (reader === null) {
                    finishRequest();
                    return null;
                }

                let result;

                try {
                    result = await readDefaultReader(reader);
                } catch (error) {
                    releaseReader();
                    finishRequest();
                    throw error;
                }

                if (result.done) {
                    releaseReader();
                    finishRequest();
                    return null;
                }

                if (TypedArrayTag(result.value) !== 'Uint8Array') {
                    const error = new TypeError('Response body must yield Uint8Array chunks');

                    try {
                        await cancelDefaultReader(reader, error);
                    } finally {
                        releaseReader();
                        finishRequest();
                    }

                    throw error;
                }

                return result.value;
            },
            cancel() {
                finishRequest();

                if (reader === null) return PromiseResolve(undefined);

                try {
                    return cancelDefaultReader(reader);
                } finally {
                    releaseReader();
                }
            },
        };
    } catch (error) {
        finishRequest();
        releaseReader();
        throw error;
    }
}
