import { lazyModule } from 'tuki:core/lazy';

// Configuration consumers can load before process has initialized its environment.
const processCore = lazyModule<typeof import('tuki:node/process-core')>('tuki:node/process-core');

export function internalEnvironment(): Record<string, string> {
    return processCore().internalEnvironment();
}
