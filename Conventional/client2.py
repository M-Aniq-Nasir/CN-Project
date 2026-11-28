import os
import socket
import struct
import threading
import time

HOST = "0.0.0.0"
PORT = 9000
CHUNK_SIZE = 65536  # 64 KB
UDP_BUF = 4096


class MetadataUdpFileTcpReceiver:
    def __init__(self, host=HOST, port=PORT, out_dir="received_files"):
        self.addr_bind = (host, port)
        self.out_dir = out_dir
        os.makedirs(self.out_dir, exist_ok=True)

        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind(self.addr_bind)

        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind(self.addr_bind)
        self.tcp_sock.listen(5)

        # Tracks latest UDP metadata/progress per file_id
        self.file_stats = {}  # {file_id: dict}
        self.lock = threading.Lock()

    def start(self):
        print(f"[*] Listening on TCP/UDP {self.addr_bind[0]}:{self.addr_bind[1]}")
        threading.Thread(target=self._udp_loop, daemon=True).start()
        while True:
            conn, addr = self.tcp_sock.accept()
            threading.Thread(target=self._handle_tcp_client, args=(conn, addr), daemon=True).start()

    def _udp_loop(self):
        while True:
            data, addr = self.udp_sock.recvfrom(UDP_BUF)
            if not data:
                continue

            msg_type = data[0:1]

            if msg_type == b"I" and len(data) >= 19:
                # FileID (4B) | TotalSize (8B) | TotalChunks (4B) | NameLen (2B) -> 18 bytes in data[1:19]
                file_id, total_size, total_chunks, name_len = struct.unpack("!IQIH", data[1:19])
                if len(data) >= 19 + name_len:
                    filename = data[19:19 + name_len].decode(errors="replace")
                    with self.lock:
                        entry = self.file_stats.setdefault(file_id, {})
                        entry.update({
                            "filename": filename,
                            "total_size": total_size,
                            "total_chunks": total_chunks,
                            "chunks_delivered": entry.get("chunks_delivered", 0),
                            "bytes_delivered": entry.get("bytes_delivered", 0),
                        })
                    print(
                        f"[UDP INFO] id={file_id} file='{filename}' "
                        f"size={total_size}B chunks={total_chunks} from {addr}"
                    )

            elif msg_type == b"P" and len(data) >= 17:
                # Type (1B) | FileID (4B) | ChunksDelivered (4B) | BytesDelivered (8B)
                file_id, chunks_done, bytes_done = struct.unpack("!IIQ", data[1:17])
                with self.lock:
                    entry = self.file_stats.setdefault(file_id, {})
                    total_chunks = entry.get("total_chunks", 0)
                    total_size = entry.get("total_size", 0)
                    entry["chunks_delivered"] = chunks_done
                    entry["bytes_delivered"] = bytes_done

                pct = (bytes_done / total_size * 100) if total_size > 0 else 0.0
                chunk_str = f"{chunks_done}/{total_chunks}" if total_chunks else f"{chunks_done}"
                print(f"[UDP PROG] id={file_id} chunks={chunk_str} bytes={bytes_done} ({pct:.1f}%)")

    def _handle_tcp_client(self, conn, addr):
        print(f"[+] TCP connected from {addr}")
        try:
            while True:
                msg_type = self._recv_exact(conn, 1)
                if not msg_type:
                    break

                if msg_type == b"F":
                    # FileID (4B) | TotalSize (8B) | NameLen (2B)
                    hdr = self._recv_exact(conn, 14)
                    file_id, total_size, name_len = struct.unpack("!IQH", hdr)
                    raw_name = self._recv_exact(conn, name_len).decode(errors="replace")
                    safe_name = os.path.basename(raw_name)
                    out_path = os.path.join(self.out_dir, safe_name)

                    start_time = time.perf_counter()
                    print(f"[TCP RECV] Starting id={file_id} '{safe_name}' ({total_size} bytes)")
                    received = 0
                    with open(out_path, "wb") as f:
                        while received < total_size:
                            to_read = min(CHUNK_SIZE, total_size - received)
                            chunk = self._recv_exact(conn, to_read)
                            f.write(chunk)
                            received += len(chunk)

                    elapsed = time.perf_counter() - start_time
                    speed_mbps = (received / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0

                    # Confirm completion reliably over TCP
                    ack = struct.pack("!cIQ", b"D", file_id, received)
                    conn.sendall(ack)
                    print(
                        f"[TCP DONE] Saved '{safe_name}' ({received} bytes) "
                        f"in {elapsed:.3f}s ({speed_mbps:.2f} MB/s)"
                    )

        except (ConnectionResetError, ConnectionError) as exc:
            print(f"[-] TCP client {addr} error/disconnect: {exc}")
        finally:
            conn.close()

    def _recv_exact(self, conn, n):
        buf = bytearray()
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise ConnectionError("TCP stream closed unexpectedly")
            buf.extend(part)
        return bytes(buf)


if __name__ == "__main__":
    MetadataUdpFileTcpReceiver().start()
