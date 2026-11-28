import os
import socket
import struct
import time

SERVER_IP = "127.0.0.1"
PORT = 9000
CHUNK_SIZE = 65536  # 64 KB


class MetadataUdpFileTcpSender:
    def __init__(self, server_ip=SERVER_IP, port=PORT):
        self.server_addr = (server_ip, port)
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.connect(self.server_addr)
        self.file_id_counter = 1

    def send_file(self, filepath, progress_every_n_chunks=4):
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        filename = os.path.basename(filepath).encode("utf-8")
        total_size = os.path.getsize(filepath)
        total_chunks = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE if total_size > 0 else 1

        file_id = self.file_id_counter
        self.file_id_counter += 1

        # 1. Send metadata over UDP: Type (1B) | FileID (4B) | TotalSize (8B) | TotalChunks (4B) | NameLen (2B)
        info_pkt = (
            struct.pack("!cIQIH", b"I", file_id, total_size, total_chunks, len(filename))
            + filename
        )
        self.udp_sock.sendto(info_pkt, self.server_addr)

        # 2. Start transfer timer, send file header over TCP, and stream chunks
        start_time = time.perf_counter()
        tcp_hdr = struct.pack("!cIQH", b"F", file_id, total_size, len(filename)) + filename
        self.tcp_sock.sendall(tcp_hdr)

        sent_bytes = 0
        sent_chunks = 0

        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break

                self.tcp_sock.sendall(chunk)
                sent_bytes += len(chunk)
                sent_chunks += 1

                if sent_chunks % progress_every_n_chunks == 0 or sent_bytes == total_size:
                    prog_pkt = struct.pack("!cIIQ", b"P", file_id, sent_chunks, sent_bytes)
                    self.udp_sock.sendto(prog_pkt, self.server_addr)

        # 3. Wait for reliable completion confirmation over TCP
        done_hdr = self._recv_exact(13)  # 'D' (1B) + file_id (4B) + bytes (8B)
        elapsed = time.perf_counter() - start_time

        msg_type, ack_id, ack_bytes = struct.unpack("!cIQ", done_hdr)
        if msg_type != b"D" or ack_id != file_id or ack_bytes != total_size:
            raise RuntimeError(
                f"Transfer mismatch for id={file_id}: expected {total_size}B, got {ack_bytes}B"
            )

        speed_mbps = (sent_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
        print(
            f"[✓] Sent '{filename.decode()}' ({sent_bytes} bytes, {sent_chunks} chunks) "
            f"in {elapsed:.3f}s ({speed_mbps:.2f} MB/s)"
        )
        return elapsed

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            part = self.tcp_sock.recv(n - len(buf))
            if not part:
                raise ConnectionError("TCP connection closed before completion ACK")
            buf.extend(part)
        return bytes(buf)

    def close(self):
        self.tcp_sock.close()
        self.udp_sock.close()


if __name__ == "__main__":
    test_file = "test.bin"

    sender = MetadataUdpFileTcpSender()
    try:
        sender.send_file(test_file, progress_every_n_chunks=4)
        time.sleep(0.2)
    finally:
        sender.close()
