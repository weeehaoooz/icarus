// Vitest setup. Node 25+ defines a global `localStorage` getter that returns undefined unless Node
// runs with --localstorage-file, and it shadows jsdom's Storage. Icarus services read localStorage
// on construction, so install an in-memory Storage when the global one is unusable.
if (typeof globalThis.localStorage?.getItem !== 'function') {
  const data = new Map<string, string>();
  const storage: Storage = {
    get length() {
      return data.size;
    },
    clear: () => data.clear(),
    getItem: (key) => data.get(key) ?? null,
    key: (index) => [...data.keys()][index] ?? null,
    removeItem: (key) => void data.delete(key),
    setItem: (key, value) => void data.set(key, String(value)),
  };
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: storage });
}
