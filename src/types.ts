export interface Env {
  KV?: KVNamespace;
  ADMIN?: string;
  admin?: string;
  PASSWORD?: string;
  password?: string;
  pswd?: string;
  TOKEN?: string;
  KEY?: string;
  UUID?: string;
  uuid?: string;
  HOST?: string;
  PATH?: string;
  PROXYIP?: string;
  URL?: string;
  GO2SOCKS5?: string;
  OFF_LOG?: string;
  DEBUG?: string;
  BEST_SUB?: string;
  PRELOAD_RACE_DIAL?: string;
  TCP_CONCURRENT_DIAL?: string;
  PROXY_CONCURRENT_DIAL?: string;
  [key: string]: unknown;
}

export interface SocketAddress {
  hostname: string;
  port: number;
}

export interface SocketOptions {
  secureTransport?: "on" | "off" | "starttls";
  allowHalfOpen?: boolean;
}

export interface WorkerSocket {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  opened: Promise<unknown>;
  closed: Promise<void>;
  close(): Promise<void>;
  startTls?(options?: Record<string, unknown>): WorkerSocket;
}

export type TcpConnector = (
  options: string | SocketAddress,
  init?: SocketOptions,
) => WorkerSocket;

export interface ProxyContext {
  trojanFallbackAddress?: string | null;
  proxyIp?: string;
  proxyType?: string | null;
  proxyAccount?: string;
  proxyGlobal?: boolean;
  proxyParams?: Record<string, any>;
  proxyFallback?: boolean;
  [key: string]: any;
}

export type ConfigJson = Record<string, any>;

export interface RuntimeState {
  configJson: ConfigJson | undefined;
  cachedSocks5Whitelist: string[] | null;
  debugLogging: boolean;
  socks5Whitelist: string[];
  tcpConcurrentDialCount: number;
  proxyConcurrentDialCount: number;
  preloadRaceDial: boolean;
}
