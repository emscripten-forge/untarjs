export type FilesData = { [filename: string]: Uint8Array };

export type FileType = 'file' | 'directory' | 'symlink' | 'hardlink' | 'other';

export interface IFileMetadata {
  /** Permission bits of the entry, e.g. 0o755 */
  mode: number;
  /** Kind of entry in the archive */
  type: FileType;
  /** Size in bytes of the extracted data */
  size: number;
  /** Last modification time, in seconds since the Unix epoch */
  mtime: number;
  /** Owner user id */
  uid: number;
  /** Owner group id */
  gid: number;
  /** Target of the link, for symlinks and hardlinks */
  linkTarget?: string;
}

export interface IFileEntry {
  data: Uint8Array;
  metadata: IFileMetadata;
}

export type FilesDataWithMetadata = { [filename: string]: IFileEntry };

export interface IUnpackJSAPI {
  extractData: (
    data: Uint8Array,
    decompressionOnly?: boolean
  ) => Promise<FilesData>;
  extract: (url: string) => Promise<FilesData>;
  /**
   * Same as `extractData`, but every file comes with its metadata
   * (permissions, type, modification time, owner, link target)
   */
  extractDataWithMetadata: (
    data: Uint8Array,
    decompressionOnly?: boolean
  ) => Promise<FilesDataWithMetadata>;
  /**
   * Same as `extract`, but every file comes with its metadata
   * (permissions, type, modification time, owner, link target)
   */
  extractWithMetadata: (url: string) => Promise<FilesDataWithMetadata>;
}
