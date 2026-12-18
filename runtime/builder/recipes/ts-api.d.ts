// Deliberately minimal compiler ambient surface. No globals, packages,
// constructors, host calls or methods on the supplied byte buffers.
interface Array<T> {}
interface Boolean {}
interface Function {}
interface CallableFunction extends Function {}
interface NewableFunction extends Function {}
interface IArguments {}
interface Number {}
interface Object {}
interface RegExp {}
interface String {}
interface Uint8Array {
  readonly length: number;
  [index: number]: number;
}
