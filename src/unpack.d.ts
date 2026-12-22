export interface IWasmModule {
  wasmMemory: WebAssembly.Memory;
  /** The archive being read, pulled by unpack.c (see js_read_input) */
  untarjsInput?: Uint8Array;
  UTF8ToString(ptr: number): string;
  _malloc(size: number): number;
  _free(ptr: number): void;
  _reader_open(inputSize: number, decompressionOnly: boolean): number;
  _reader_next(readerPtr: number): number;
  _reader_read(readerPtr: number): number;
  _reader_chunk(readerPtr: number): number;
  _reader_chunk_offset(readerPtr: number): number;
  _reader_status(readerPtr: number): number;
  _reader_error(readerPtr: number): number;
  _reader_close(readerPtr: number): void;
  getValue(ptr: number, type: string): number;
}

declare const unpack: {
  (options: { locateFile: (path: string) => string }): Promise<IWasmModule>;
};

export default unpack;
