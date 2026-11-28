import os
import socket
import struct
import threading
import time

HOST = "0.0.0.0"
UDP_PORT = 9000
TCP_PORTS = [9001, 9002, 9003]
CHUNK_SIZE = 65536  # 64 KB
UDP_BUF = 65535


def make_tcp_listener(host, port):
    proto = getattr(socket, "IPPROTO_MPTCP", socket.IPPROTO_TCP)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto)
    except OSError:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(10)
    return sock


class UdpCheckedMultiPortReceiver:
    def __init__(self, host=HOST, udp_port=UDP_PORT, tcp_ports=TCP_PORTS, out_dir="received_files"):
        self.host = host
        self.udp_port = udp_port
        self.tcp_ports = tcp_ports
        self.out_dir = out_dir
        os.makedirs(self.out_dir, exist_ok=True)

        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind((self.host, self.udp_port))

        self.transfers = {}  # {file_id: dict}
        self.lock = threading.Lock()

    def start(self):
        print(f"[*] UDP checker/verify listening on {self.host}:{self.udp_port}")
        threading.Thread(target=self._udp_loop, daemon=True).start()

        for path_idx, port in enumerate(self.tcp_ports):
            srv = make_tcp_listener(self.host, port)
            print(f"[*] TCP Path #{path_idx} (port {port}) listening on {self.host}:{port}")
            threading.Thread(
                target=self._accept_loop, args=(srv, path_idx, port), daemon=True
            ).start()

        while True:
            time.sleep(1)

    def _udp_loop(self):
        while True:
            data, addr = self.udp_sock.recvfrom(UDP_BUF)
            if not data:
                continue

            msg_type = data[0:1]

            # UDP PORT CHECK ('K'): Type(1B) | ProbeID(4B) | PathIdx(4B) | TcpPort(4B)
            if msg_type == b"K" and len(data) >= 13:
                self.udp_sock.sendto(b"A" + data[1:13], addr)

            # UDP METADATA ('I'): Type(1B) | FileID(4B) | TotalSize(8B) | TotalChunks(4B) | NameLen(2B)
            elif msg_type == b"I" and len(data) >= 19:
                file_id, total_size, total_chunks, name_len = struct.unpack("!IQIH", data[1:19])
                if len(data) >= 19 + name_len:
                    filename = os.path.basename(
                        data[19:19 + name_len].decode(errors="replace")
                    )
                    with self.lock:
                        tr = self.transfers.setdefault(
                            file_id,
                            {
                                "chunks": {},
                                "written": False,
                                "start_time": time.perf_counter(),
                            },
                        )
                        tr.update(
                            {
                                "filename": filename,
                                "total_size": total_size,
                                "total_chunks": total_chunks,
                            }
                        )
                    print(
                        f"[UDP INFO] id={file_id} file='{filename}' "
                        f"size={total_size}B chunks={total_chunks} from {addr}"
                    )

            # UDP PROGRESS ('G'): Type(1B) | FileID(4B) | ChunksSent(4B) | BytesSent(8B)
            elif msg_type == b"G" and len(data) >= 17:
                file_id, chunks_sent, bytes_sent = struct.unpack("!IIQ", data[1:17])
                with self.lock:
                    tr = self.transfers.get(file_id, {})
                    total_chunks = tr.get("total_chunks", 0)
                    total_size = tr.get("total_size", 0)
                pct = (bytes_sent / total_size * 100) if total_size > 0 else 0.0
                c_str = f"{chunks_sent}/{total_chunks}" if total_chunks else f"{chunks_sent}"
                print(f"[UDP PROG] id={file_id} chunks={c_str} bytes={bytes_sent} ({pct:.1f}%)")

            # UDP VERIFY CHUNKS ('V'): Type(1B) | FileID(4B) | TotalChunks(4B)
            elif msg_type == b"V" and len(data) >= 9:
                file_id, total_chunks = struct.unpack("!II", data[1:9])
                with self.lock:
                    tr = self.transfers.get(file_id)
                    got_seqs = set(tr["chunks"].keys()) if tr else set()
                    missing = [i for i in range(total_chunks) if i not in got_seqs]

                    if not missing and tr and not tr["written"]:
                        tr["written"] = True
                        elapsed = time.perf_counter() - tr["start_time"]
                        self._write_file_locked(tr)
                        speed = (tr["total_size"] / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
                        print(
                            f"[DONE] Saved '{tr['filename']}' ({tr['total_size']} bytes) "
                            f"in {elapsed:.3f}s ({speed:.2f} MB/s)"
                        )
                    total_size = tr["total_size"] if tr else 0

                if not missing:
                    # Reply over UDP: 'D' | FileID(4B) | TotalSize(8B)
                    self.udp_sock.sendto(struct.pack("!cIQ", b"D", file_id, total_size), addr)
                else:
                    # Cap sequence list per UDP packet so it stays within a single datagram
                    max_seqs = (UDP_BUF - 9) // 4
                    seqs_to_send = missing[:max_seqs]
                    print(
                        f"[UDP RETX REQ] file_id={file_id} missing={len(missing)} "
                        f"(reporting {len(seqs_to_send)} via UDP)"
                    )
                    resp = bytearray(struct.pack("!cII", b"M", file_id, len(seqs_to_send)))
                    for seq in seqs_to_send:
                        resp.extend(struct.pack("!I", seq))
                    self.udp_sock.sendto(bytes(resp), addr)

    def _accept_loop(self, srv, path_idx, port):
        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=self._handle_tcp_path, args=(conn, addr, path_idx, port), daemon=True
            ).start()

    def _handle_tcp_path(self, conn, addr, path_idx, port):
        try:
            while True:
                msg_type = self._recv_exact(conn, 1, allow_eof=True)
                if not msg_type:
                    break

                # Chunk packet ('C'): FileID(4B) | Seq(4B) | TotalChunks(4B) | TotalSize(8B) | NameLen(2B)
                if msg_type == b"C":
                    hdr = self._recv_exact(conn, 22)
                    file_id, seq, total_chunks, total_size, name_len = struct.unpack("!IIIQH", hdr)
                    filename = os.path.basename(
                        self._recv_exact(conn, name_len).decode(errors="replace")
                    )
                    data_len = struct.unpack("!I", self._recv_exact(conn, 4))[0]
                    payload = self._recv_exact(conn, data_len)

                    with self.lock:
                        tr = self.transfers.setdefault(
                            file_id,
                            {
                                "filename": filename,
                                "total_size": total_size,
                                "total_chunks": total_chunks,
                                "chunks": {},
                                "written": False,
                                "start_time": time.perf_counter(),
                            },
                        )
                        tr["chunks"][seq] = payload

        except (ConnectionResetError, ConnectionError, OSError):
            pass
        finally:
            conn.close()

    def _write_file_locked(self, tr):
        out_path = os.path.join(self.out_dir, tr["filename"])
        with open(out_path, "wb") as f:
            for i in range(tr["total_chunks"]):
                f.write(tr["chunks"][i])

    def _recv_exact(self, conn, n, allow_eof=False):
        buf = bytearray()
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                if allow_eof and len(buf) == 0:
                    return b""
                raise ConnectionError("TCP connection closed unexpectedly")
            buf.extend(part)
        return bytes(buf)


if __name__ == "__main__":
    UdpCheckedMultiPortReceiver().start()