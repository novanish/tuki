import { primordials } from 'tuki:core/primordials';
import { lazyModule } from 'tuki:core/lazy';

const { ObjectDefineProperty } = primordials;
const load = lazyModule<typeof import('tuki:node-sqlite/storage')>('tuki:node-sqlite/storage');
// Keep lazy storage access out of ordinary global enumeration. Reading the
// unconfigured localStorage getter intentionally throws, but enumerating the
// global object must not force that getter or initialize a database.
function install(name: string, factory: () => unknown): void {
    let initialized = false;
    let value: unknown;
    ObjectDefineProperty(globalThis, name, {
        configurable: true,
        enumerable: false,
        get() {
            if (!initialized) {
                value = factory();
                initialized = true;
            }
            return value;
        },
        set(replacement) {
            initialized = true;
            value = replacement;
        },
    });
}
install('Storage', () => load().Storage);
install('sessionStorage', () => load().globalStorage('sessionStorage'));
install('localStorage', () => load().globalStorage('localStorage'));
