import os
import socket
import struct
import threading
import time

SERVER_IP = "192.168.10.40"  #change to recieving client ip address
UDP_PORT = 9000
TCP_PORTS = [9001, 9002, 9003]
CHUNK_SIZE = 65536  # 64 KB
CHECKS_PER_PORT = 5
MAX_ACCEPTABLE_LOSS = 0.40
MAX_RETRIES = 3
SEND_TIMEOUT = 5.0
UDP_VERIFY_TIMEOUT = 0.25
FILE_PATH = r"sample.bin"


def connect_tcp_path(ip, port):
    proto = getattr(socket, "IPPROTO_MPTCP", socket.IPPROTO_TCP)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto)
    except OSError:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    sock.connect((ip, port))
    sock.settimeout(SEND_TIMEOUT)
    return sock




class UdpCheckedEqualChunkSender:
    def __init__(self, server_ip=SERVER_IP, udp_port=UDP_PORT, tcp_ports=TCP_PORTS):
        self.server_ip = server_ip
        self.udp_addr = (server_ip, udp_port)
        self.tcp_ports = list(tcp_ports)

        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.checker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.checker_sock.settimeout(0.15)

        self.verify_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.verify_sock.settimeout(UDP_VERIFY_TIMEOUT)

        self.tcp_paths = [connect_tcp_path(server_ip, p) for p in self.tcp_ports]
        self.path_locks = [threading.Lock() for _ in self.tcp_paths]
        self.state_lock = threading.Lock()

        self.port_stats = {
            idx: {"port": p, "rtt_ms": 1.0, "loss": 0.0, "healthy": True}
            for idx, p in enumerate(self.tcp_ports)
        }
        self.best_port_idx = 0

        self.file_id_counter = 1
        self.running = True

        self._check_all_ports_once(probe_base=1)
        threading.Thread(target=self._udp_checker_loop, daemon=True).start()

    def _check_all_ports_once(self, probe_base):
        updated = {}
        best_idx = None
        best_rtt = float("inf")

        for idx, port in enumerate(self.tcp_ports):
            acks = 0
            rtts = []

            for c in range(CHECKS_PER_PORT):
                probe_id = probe_base + c
                pkt = struct.pack("!cIII", b"K", probe_id, idx, port)
                t0 = time.perf_counter()
                try:
                    self.checker_sock.sendto(pkt, self.udp_addr)
                    resp, _ = self.checker_sock.recvfrom(64)
                    if len(resp) >= 13 and resp[0:1] == b"A":
                        _, r_probe, r_idx, _ = struct.unpack("!cIII", resp[:13])
                        if r_probe == probe_id and r_idx == idx:
                            acks += 1
                            rtts.append((time.perf_counter() - t0) * 1000.0)
                except (socket.timeout, OSError):
                    pass

            loss = 1.0 - (acks / CHECKS_PER_PORT)
            avg_rtt = (sum(rtts) / len(rtts)) if rtts else float("inf")
            healthy = loss <= MAX_ACCEPTABLE_LOSS

            updated[idx] = {
                "port": port,
                "rtt_ms": avg_rtt,
                "loss": loss,
                "healthy": healthy,
            }

            if healthy and avg_rtt < best_rtt:
                best_rtt = avg_rtt
                best_idx = idx

        if best_idx is None:
            best_idx = 0
            for idx in updated:
                updated[idx]["healthy"] = True

        with self.state_lock:
            self.port_stats = updated
            self.best_port_idx = best_idx

        summary = ", ".join(
            f"p{s['port']}: rtt={s['rtt_ms']:.2f}ms loss={s['loss']:.0%}"
            for s in updated.values()
        )
        print(f"[UDP CHECK] Best port={self.tcp_ports[best_idx]} | {summary}")

    def _udp_checker_loop(self):
        probe_id = 100
        while self.running:
            time.sleep(2.0)
            if not self.running:
                break
            probe_id += CHECKS_PER_PORT
            self._check_all_ports_once(probe_id)

    def _get_equal_allocation_indices(self):
        with self.state_lock:
            active = [idx for idx, s in self.port_stats.items() if s["healthy"]]
            return active if active else list(range(len(self.tcp_paths)))

    def _send_chunk_pkt(self, path_idx, file_id, seq, total_chunks, total_size, filename, chunk):
        pkt = (
            struct.pack(
                "!cIIIQH", b"C", file_id, seq, total_chunks, total_size, len(filename)
            )
            + filename
            + struct.pack("!I", len(chunk))
            + chunk
        )
        with self.path_locks[path_idx]:
            self.tcp_paths[path_idx].sendall(pkt)

    def _udp_verify_file(self, file_id, total_chunks, max_udp_attempts=5):
        req = struct.pack("!cII", b"V", file_id, total_chunks)
        for _ in range(max_udp_attempts):
            self.verify_sock.sendto(req, self.udp_addr)
            try:
                resp, _ = self.verify_sock.recvfrom(65535)
                if not resp:
                    continue
                r_type = resp[0:1]
                if r_type == b"D" and len(resp) >= 13:
                    _, r_id, _ = struct.unpack("!cIQ", resp[:13])
                    if r_id == file_id:
                        return b"D", []
                elif r_type == b"M" and len(resp) >= 9:
                    _, r_id, count = struct.unpack("!cII", resp[:9])
                    expected_len = 9 + count * 4
                    if r_id == file_id and len(resp) >= expected_len:
                        seqs = [
                            struct.unpack("!I", resp[9 + i * 4 : 13 + i * 4])[0]
                            for i in range(count)
                        ]
                        return b"M", seqs
            except socket.timeout:
                continue
        raise TimeoutError(f"UDP verification timed out for file_id={file_id}")

    def send_file(self, filepath, progress_every_n_chunks=64):
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        filename = os.path.basename(filepath).encode("utf-8")
        total_size = os.path.getsize(filepath)
        total_chunks = max(1, (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE)

        active_indices = self._get_equal_allocation_indices()
        num_active = len(active_indices)

        with self.state_lock:
            file_id = self.file_id_counter
            self.file_id_counter += 1
            best_port = self.tcp_ports[self.best_port_idx]

        # 1. Send metadata over UDP
        info_pkt = (
            struct.pack("!cIQIH", b"I", file_id, total_size, total_chunks, len(filename))
            + filename
        )
        self.udp_sock.sendto(info_pkt, self.udp_addr)

        start_time = time.perf_counter()
        sent_bytes = 0
        sent_chunks = 0
        allocation_counts = {idx: 0 for idx in active_indices}
        stored_chunks = {}

        # 2. Allocate chunks equally across active ports in round-robin order
        with open(filepath, "rb") as f:
            seq = 0
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk and total_size > 0:
                    break
                if total_size == 0 and seq == 1:
                    break

                stored_chunks[seq] = chunk
                path_idx = active_indices[seq % num_active]
                allocation_counts[path_idx] += 1

                self._send_chunk_pkt(path_idx, file_id, seq, total_chunks, total_size, filename, chunk)

                sent_bytes += len(chunk)
                sent_chunks += 1
                seq += 1

                if sent_chunks % progress_every_n_chunks == 0 or sent_bytes == total_size:
                    prog_pkt = struct.pack("!cIIQ", b"G", file_id, sent_chunks, sent_bytes)
                    self.udp_sock.sendto(prog_pkt, self.udp_addr)

                if total_size == 0:
                    break

        # 3. Check missing chunks via UDP ('V' -> 'M'/'D') and retransmit via TCP ('C')
        retx_total = 0
        for attempt in range(MAX_RETRIES + 1):
            resp_type, missing_seqs = self._udp_verify_file(file_id, total_chunks)
            if resp_type == b"D":
                break

            if not missing_seqs:
                continue

            if attempt == MAX_RETRIES:
                raise RuntimeError(
                    f"File {file_id} still missing {len(missing_seqs)} chunk(s) after {MAX_RETRIES} retries"
                )

            retx_total += len(missing_seqs)
            print(f"[UDP->TCP RETX #{attempt + 1}] Resending {len(missing_seqs)} missing chunk(s) for file_id={file_id}")
            for r_idx, m_seq in enumerate(missing_seqs):
                p_idx = active_indices[(r_idx + attempt) % num_active]
                self._send_chunk_pkt(
                    p_idx, file_id, m_seq, total_chunks, total_size, filename, stored_chunks[m_seq]
                )

        elapsed = time.perf_counter() - start_time
        alloc_str = ", ".join(
            f"port {self.tcp_ports[i]}: {allocation_counts[i]} chunks"
            for i in active_indices
        )
        speed = (sent_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
        print(
            f"[✓] Sent '{filename.decode()}' ({alloc_str}; retx={retx_total}; "
            f"fastest UDP-checked port: {best_port}) in {elapsed:.3f}s ({speed:.2f} MB/s)"
        )
        return elapsed

    def close(self):
        self.running = False
        time.sleep(0.08)
        for s in self.tcp_paths:
            try:
                s.close()
            except OSError:
                pass
        for sock in (self.udp_sock, self.checker_sock, self.verify_sock):
            try:
                sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))

    # Enter the .bin filename here (located in the same folder)
    FILE_NAME = "test.bin"

    FILE_PATH = os.path.join(script_dir, FILE_NAME)

    if not os.path.isfile(FILE_PATH):
        raise FileNotFoundError(f"File not found: {FILE_PATH}")

    print(f"[*] Using file: {FILE_PATH}")
    print(f"[*] File size: {os.path.getsize(FILE_PATH)} bytes")

    sender = UdpCheckedEqualChunkSender()

    try:
        sender.send_file(FILE_PATH, progress_every_n_chunks=64)
    finally:
        sender.close()
