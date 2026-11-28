const fn = new Function('a', 'return a + 1');
const result = eval(userCode);
await context.evaluate(moduleSource);
const script = new vm.Script(code);
vm.runInNewContext(code, sandbox);
vm.runInContext(code, ctx);
const ctx = vm.createContext({});
globalThis.Buffer = Buffer;
self.process = process;
globalThis.fetch = fetch;
// edge-runtime polyfill setup
const bindings = createBindings(env);
const wrapper = buildSandboxFunction(source);
const buf = Buffer as any;