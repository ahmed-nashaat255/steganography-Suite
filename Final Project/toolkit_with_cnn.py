import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import struct
import zlib
import os


def jpeg_hide_eof(data: bytes, secret: str) -> bytes:
    eoi_marker = b'\xff\xd9'
    idx = data.rfind(eoi_marker)
    if idx == -1:
        raise ValueError("Invalid JPEG file: FF D9 end marker not found.")

    payload = secret.encode('utf-8')
    return data[:idx + 2] + payload

def jpeg_extract_eof(data: bytes) -> str:
    eoi_marker = b'\xff\xd9'
    idx = data.rfind(eoi_marker)
    if idx == -1 or idx + 2 >= len(data):
        return ""
    return data[idx + 2:].decode('utf-8', errors='replace')


def jpeg_hide_com(data: bytes, secret: str) -> bytes:
    if not data.startswith(b'\xff\xd8'):
        raise ValueError("Invalid JPEG file: does not start with the FF D8 marker.")

    payload = secret.encode('utf-8')
    if len(payload) > 65533:
        raise ValueError("Message too long! The maximum size for a COM segment is 65,533 bytes.")

    length = len(payload) + 2
    com_segment = b'\xff\xfe' + struct.pack('>H', length) + payload

    return data[:2] + com_segment + data[2:]

def jpeg_extract_com(data: bytes) -> str:
    idx = data.find(b'\xff\xfe')
    if idx == -1 or idx + 4 > len(data):
        return ""

    length = struct.unpack('>H', data[idx + 2 : idx + 4])[0]
    payload_length = length - 2

    start = idx + 4
    end = start + payload_length
    return data[start:end].decode('utf-8', errors='replace')


def png_hide_eof(data: bytes, secret: str) -> bytes:
    iend_chunk = b'IEND\xae\x42\x60\x82'
    idx = data.rfind(iend_chunk)
    if idx == -1:
        raise ValueError("Invalid PNG file: IEND chunk not found.")

    payload = secret.encode('utf-8')
    return data[:idx + 8] + payload

def png_extract_eof(data: bytes) -> str:
    iend_chunk = b'IEND\xae\x42\x60\x82'
    idx = data.rfind(iend_chunk)
    if idx == -1 or idx + 8 >= len(data):
        return ""
    return data[idx + 8:].decode('utf-8', errors='replace')


def png_hide_text(data: bytes, secret: str) -> bytes:
    idat_idx = data.find(b'IDAT')
    if idat_idx == -1 or idat_idx < 4:
        raise ValueError("Invalid PNG file: IDAT chunk not found.")

    keyword = b'Comment'
    null_sep = b'\x00'
    payload = secret.encode('utf-8')

    chunk_data = keyword + null_sep + payload
    chunk_type = b'tEXt'

    length_bytes = struct.pack('>I', len(chunk_data))
    crc_val = zlib.crc32(chunk_type + chunk_data) & 0xffffffff
    crc_bytes = struct.pack('>I', crc_val)

    full_chunk = length_bytes + chunk_type + chunk_data + crc_bytes

    insert_pos = idat_idx - 4
    return data[:insert_pos] + full_chunk + data[insert_pos:]

def png_extract_text(data: bytes) -> str:
    search_pattern = b'tEXtComment\x00'
    idx = data.find(search_pattern)
    if idx == -1 or idx < 4:
        return ""

    chunk_data_len = struct.unpack('>I', data[idx - 4 : idx])[0]

    msg_start = idx + 12
    msg_end = idx + 4 + chunk_data_len
    return data[msg_start:msg_end].decode('utf-8', errors='replace')


def pdf_hide_eof(data: bytes, secret: str) -> bytes:
    eof_marker = b'%%EOF'
    idx = data.rfind(eof_marker)
    if idx == -1:
        raise ValueError("Invalid PDF file: %%EOF marker not found.")

    payload = secret.encode('utf-8')
    return data[:idx + 5] + payload

def pdf_extract_eof(data: bytes) -> str:
    eof_marker = b'%%EOF'
    idx = data.rfind(eof_marker)
    if idx == -1 or idx + 5 >= len(data):
        return ""

    extracted = data[idx + 5:].strip(b'\r\n')
    return extracted.decode('utf-8', errors='replace')


def pdf_hide_meta(data: bytes, secret: str) -> bytes:
    payload = secret.encode('utf-8')
    meta_entry = b'/Keywords (' + payload + b')'

    idx = data.rfind(b'<<')
    if idx == -1:
        eof_idx = data.rfind(b'%%EOF')
        if eof_idx == -1:
            raise ValueError("Invalid PDF file.")
        return data[:eof_idx] + b'\n<< ' + meta_entry + b' >>\n' + data[eof_idx:]

    return data[:idx + 2] + b' ' + meta_entry + b' ' + data[idx + 2:]

def pdf_extract_meta(data: bytes) -> str:
    marker = b'/Keywords ('
    idx = data.rfind(marker)
    if idx == -1:
        return ""

    start = idx + len(marker)
    end = data.find(b')', start)
    if end == -1:
        return ""

    return data[start:end].decode('utf-8', errors='replace')


class SteganographyApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secret Message Hide & Extract Tool (JPEG / PNG / PDF)")
        self.root.geometry("620x550")
        self.root.resizable(False, False)

        self.selected_file_path = ""

        self.methods_map = {
            "JPEG": [
                "1. Append After EOF (FF D9)",
                "2. COM Comment Segment (FF FE)"
            ],
            "PNG": [
                "1. Append After IEND",
                "2. tEXt Chunk (Keyword/Value)"
            ],
            "PDF": [
                "1. Append After Final %%EOF",
                "2. Info Dictionary (/Keywords)"
            ]
        }

        self.create_widgets()
        self.update_methods()

    def create_widgets(self):
        title_lbl = tk.Label(
            self.root,
            text="Secret Message Hide & Extract Tool",
            font=("Arial", 14, "bold"),
            pady=10
        )
        title_lbl.pack()

        config_frame = tk.LabelFrame(self.root, text=" 1. Choose File Type and Method ", font=("Arial", 10, "bold"), padx=10, pady=10)
        config_frame.pack(fill="x", padx=15, pady=5)

        tk.Label(config_frame, text="File Type:", font=("Arial", 10)).grid(row=0, column=0, sticky="w", pady=5)
        self.file_type_var = tk.StringVar(value="JPEG")
        self.file_type_combo = ttk.Combobox(
            config_frame,
            textvariable=self.file_type_var,
            values=["JPEG", "PNG", "PDF"],
            state="readonly",
            width=35
        )
        self.file_type_combo.grid(row=0, column=1, padx=10, pady=5)
        self.file_type_combo.bind("<<ComboboxSelected>>", self.update_methods)

        tk.Label(config_frame, text="Method:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=5)
        self.method_var = tk.StringVar()
        self.method_combo = ttk.Combobox(
            config_frame,
            textvariable=self.method_var,
            state="readonly",
            width=35
        )
        self.method_combo.grid(row=1, column=1, padx=10, pady=5)

        upload_btn = tk.Button(
            config_frame,
            text="📁 Choose File (Upload)",
            command=self.upload_file,
            bg="#0275d8",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=10
        )
        upload_btn.grid(row=0, column=2, rowspan=2, padx=10)

        self.file_label = tk.Label(config_frame, text="No file selected yet", fg="gray", font=("Arial", 9))
        self.file_label.grid(row=2, column=0, columnspan=3, sticky="w", pady=(5, 0))

        hide_frame = tk.LabelFrame(self.root, text=" 2. Hide a Secret Word or Message (Hide / Inject) ", font=("Arial", 10, "bold"), padx=10, pady=10)
        hide_frame.pack(fill="x", padx=15, pady=10)

        tk.Label(hide_frame, text="Type your secret message here:", font=("Arial", 10)).pack(anchor="w")
        self.secret_entry = tk.Entry(hide_frame, font=("Arial", 11), width=60)
        self.secret_entry.pack(fill="x", pady=5)

        hide_btn = tk.Button(
            hide_frame,
            text="🔒 Hide Message and Save New File",
            command=self.hide_message,
            bg="#5cb85c",
            fg="white",
            font=("Arial", 10, "bold"),
            pady=5
        )
        hide_btn.pack(fill="x", pady=5)

        extract_frame = tk.LabelFrame(self.root, text=" 3. Extract the Hidden Message (Extract) ", font=("Arial", 10, "bold"), padx=10, pady=10)
        extract_frame.pack(fill="both", expand=True, padx=15, pady=5)

        extract_btn = tk.Button(
            extract_frame,
            text="🔍 Extract the Hidden Word from the Uploaded File",
            command=self.extract_message,
            bg="#f0ad4e",
            fg="white",
            font=("Arial", 10, "bold"),
            pady=5
        )
        extract_btn.pack(fill="x", pady=5)

        tk.Label(extract_frame, text="Extracted text:", font=("Arial", 10)).pack(anchor="w")
        self.extracted_text = tk.Text(extract_frame, height=4, font=("Arial", 11), bg="#f7f7f9")
        self.extracted_text.pack(fill="both", expand=True, pady=5)

    def update_methods(self, event=None):
        ftype = self.file_type_var.get()
        methods = self.methods_map.get(ftype, [])
        self.method_combo["values"] = methods
        if methods:
            self.method_combo.current(0)

        self.selected_file_path = ""
        self.file_label.config(text="No file selected yet", fg="gray")

    def upload_file(self):
        ftype = self.file_type_var.get()
        ext_map = {
            "JPEG": [("JPEG Files", "*.jpg *.jpeg")],
            "PNG": [("PNG Files", "*.png")],
            "PDF": [("PDF Files", "*.pdf")]
        }

        filepath = filedialog.askopenfilename(
            title=f"Select a {ftype} file",
            filetypes=ext_map.get(ftype, [("All Files", "*.*")])
        )

        if filepath:
            self.selected_file_path = filepath
            filename = os.path.basename(filepath)
            self.file_label.config(text=f"Selected file: {filename}", fg="green")

    def hide_message(self):
        if not self.selected_file_path:
            messagebox.showwarning("Warning", "Please upload a file first!")
            return

        secret = self.secret_entry.get()
        if not secret:
            messagebox.showwarning("Warning", "Please type the word or message you want to hide!")
            return

        ftype = self.file_type_var.get()
        method_idx = self.method_combo.current()

        try:
            with open(self.selected_file_path, "rb") as f:
                data = f.read()

            if ftype == "JPEG":
                new_data = jpeg_hide_eof(data, secret) if method_idx == 0 else jpeg_hide_com(data, secret)
                default_ext = ".jpg"
            elif ftype == "PNG":
                new_data = png_hide_eof(data, secret) if method_idx == 0 else png_hide_text(data, secret)
                default_ext = ".png"
            elif ftype == "PDF":
                new_data = pdf_hide_eof(data, secret) if method_idx == 0 else pdf_hide_meta(data, secret)
                default_ext = ".pdf"

            save_path = filedialog.asksaveasfilename(
                title="Save the file after hiding the message",
                defaultextension=default_ext,
                filetypes=[(f"{ftype} File", f"*{default_ext}")]
            )

            if save_path:
                with open(save_path, "wb") as f:
                    f.write(new_data)
                messagebox.showinfo("Success", f"Message hidden and new file saved successfully at:\n{save_path}")

        except Exception as e:
            messagebox.showerror("Error", f"An error occurred while hiding the message:\n{str(e)}")

    def extract_message(self):
        if not self.selected_file_path:
            messagebox.showwarning("Warning", "Please upload a file first!")
            return

        ftype = self.file_type_var.get()
        method_idx = self.method_combo.current()

        try:
            with open(self.selected_file_path, "rb") as f:
                data = f.read()

            if ftype == "JPEG":
                extracted = jpeg_extract_eof(data) if method_idx == 0 else jpeg_extract_com(data)
            elif ftype == "PNG":
                extracted = png_extract_eof(data) if method_idx == 0 else png_extract_text(data)
            elif ftype == "PDF":
                extracted = pdf_extract_eof(data) if method_idx == 0 else pdf_extract_meta(data)

            self.extracted_text.delete("1.0", tk.END)
            if extracted:
                self.extracted_text.insert(tk.END, extracted)
                messagebox.showinfo("Extraction Complete", "The hidden message was found and extracted successfully!")
            else:
                self.extracted_text.insert(tk.END, "[No hidden message found using this method]")
                messagebox.showwarning("Search Result", "No hidden message was found using the selected method.")

        except Exception as e:
            messagebox.showerror("Error", f"An error occurred during extraction:\n{str(e)}")


import hashlib
import math

import numpy as np
from PIL import Image


HEADER_BITS = 32


def bytes_to_bits(data: bytes) -> list:
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def bits_to_bytes(bits) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        value = 0
        for b in bits[i:i + 8]:
            value = (value << 1) | b
        out.append(value)
    return bytes(out)


def build_payload_bits(message: bytes) -> list:
    header = [(len(message) >> (HEADER_BITS - 1 - i)) & 1 for i in range(HEADER_BITS)]
    return header + bytes_to_bits(message)


def unpack_payload(extract_fn, plane) -> bytes:
    header = extract_fn(plane, HEADER_BITS)
    if len(header) < HEADER_BITS:
        raise ValueError("No hidden message found (image too small).")

    length = 0
    for b in header:
        length = (length << 1) | b

    if length * 8 > plane.size:
        raise ValueError("No valid hidden message found "
                         "(wrong technique, or this image has no hidden data).")

    total = HEADER_BITS + length * 8
    bits = extract_fn(plane, total)
    if len(bits) < total:
        raise ValueError("No valid hidden message found "
                         "(wrong technique, or this image has no hidden data).")
    return bits_to_bytes(bits[HEADER_BITS:])


def xor_crypt(data: bytes, password: str) -> bytes:
    key = hashlib.sha256(password.encode("utf-8")).digest()
    out = bytearray(len(data))
    for block_no in range(0, len(data), 32):
        stream = hashlib.sha256(key + (block_no // 32).to_bytes(8, "big")).digest()
        for i, byte in enumerate(data[block_no:block_no + 32]):
            out[block_no + i] = byte ^ stream[i]
    return bytes(out)


def lsb_embed(plane, bits):
    flat = plane.flatten().astype(np.int32)
    if len(bits) > flat.size:
        raise ValueError(f"Message too long for LSB: need {len(bits)} bits, "
                         f"image has only {flat.size} pixels.")
    if bits:
        flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | np.array(bits, dtype=np.int32)
    return flat.reshape(plane.shape).astype(np.uint8)


def lsb_extract(plane, nbits):
    flat = plane.flatten()
    return [int(v) & 1 for v in flat[:nbits]]


PVD_RANGES = [(0, 7), (8, 15), (16, 31), (32, 63), (64, 127), (128, 255)]


def _pvd_range(d):
    for a, b in PVD_RANGES:
        if a <= d <= b:
            return a, b
    raise ValueError("difference out of range")


def _pvd_bit_count(a, b):
    return (b - a + 1).bit_length() - 1


def _pvd_usable(m, b):
    return (m + (b + 1) // 2 <= 255) and (m - b // 2 >= 0)


def pvd_embed(plane, bits):
    pix = plane.flatten().astype(np.int32).tolist()
    pos, total = 0, len(bits)

    for i in range(0, len(pix) - 1, 2):
        if pos >= total:
            break
        p1, p2 = pix[i], pix[i + 1]
        d = abs(p1 - p2)
        a, b = _pvd_range(d)
        n = _pvd_bit_count(a, b)
        m = (p1 + p2) // 2
        if not _pvd_usable(m, b):
            continue

        chunk = bits[pos:pos + n]
        chunk = chunk + [0] * (n - len(chunk))
        pos += n
        val = 0
        for bit in chunk:
            val = (val << 1) | bit

        d_new = a + val
        hi, lo = (d_new + 1) // 2, d_new // 2
        if p1 >= p2:
            pix[i], pix[i + 1] = m + hi, m - lo
        else:
            pix[i], pix[i + 1] = m - lo, m + hi

    if pos < total:
        raise ValueError("Message too long for PVD: the image does not have enough capacity.")
    return np.array(pix, dtype=np.uint8).reshape(plane.shape)


def pvd_extract(plane, nbits):
    pix = plane.flatten().astype(np.int32).tolist()
    bits = []

    for i in range(0, len(pix) - 1, 2):
        if len(bits) >= nbits:
            break
        p1, p2 = pix[i], pix[i + 1]
        d = abs(p1 - p2)
        a, b = _pvd_range(d)
        n = _pvd_bit_count(a, b)
        m = (p1 + p2) // 2
        if not _pvd_usable(m, b):
            continue
        val = d - a
        bits.extend(int(c) for c in format(val, f"0{n}b"))

    return bits[:nbits]


def _dct_matrix(n=4):
    t = np.zeros((n, n))
    for k in range(n):
        ck = math.sqrt(1.0 / n) if k == 0 else math.sqrt(2.0 / n)
        for i in range(n):
            t[k][i] = ck * math.cos((2 * i + 1) * k * math.pi / (2 * n))
    return t


DCT_T = _dct_matrix(4)
DCT_Q = np.array([[4, 2, 2, 4],
                  [3, 3, 3, 4],
                  [3, 3, 4, 6],
                  [3, 4, 5, 7]], dtype=float)
_AC_POSITIONS = [(i, j) for i in range(4) for j in range(4) if (i, j) != (0, 0)]


def _dct_quantize(block):
    x = block.astype(float) - 128.0
    d = DCT_T @ x @ DCT_T.T
    return np.rint(d / DCT_Q).astype(int)


def _dct_reconstruct(q):
    d = q * DCT_Q
    x = DCT_T.T @ d @ DCT_T
    return np.clip(np.rint(x + 128.0), 0, 255).astype(np.uint8)


def _dct_eligible(q):
    return [(i, j) for (i, j) in _AC_POSITIONS if abs(int(q[i][j])) >= 2]


DCT_MARGIN = 12


def _dct_block_ok(block):
    return int(block.min()) >= DCT_MARGIN and int(block.max()) <= 255 - DCT_MARGIN


def _dct_block_bits(block):
    if not _dct_block_ok(block):
        return []
    q = _dct_quantize(block)
    return [abs(int(q[i][j])) % 2 for (i, j) in _dct_eligible(q)]


def _dct_embed_block(block, bits):
    if not _dct_block_ok(block):
        return block, 0
    q0 = _dct_quantize(block)
    eligible = _dct_eligible(q0)
    k = min(len(bits), len(eligible))
    if k == 0:
        return block, 0

    for attempt in range(64):
        q = q0.copy()
        for idx in range(k):
            i, j = eligible[idx]
            v = int(q[i][j])
            if abs(v) % 2 != bits[idx]:
                v += 1 if v > 0 else -1
            if (attempt >> (idx % 6)) & 1:
                v += 2 if v > 0 else -2
            q[i][j] = v

        new_block = _dct_reconstruct(q)
        check = _dct_block_bits(new_block)
        ok = (check == bits[:k]) if k == len(eligible) else (check[:k] == bits[:k])
        if ok:
            return new_block, k

    raise ValueError("DCT embedding failed for a block (extremely noisy pixels, or pixels too "
                     "close to 0/255). Try a natural image or another technique.")


def dct_embed(plane, bits):
    out = plane.copy()
    h, w = plane.shape
    pos = 0
    for r in range(0, h - 3, 4):
        for c in range(0, w - 3, 4):
            if pos >= len(bits):
                return out
            new_block, used = _dct_embed_block(out[r:r + 4, c:c + 4], bits[pos:])
            out[r:r + 4, c:c + 4] = new_block
            pos += used
    if pos < len(bits):
        raise ValueError("Message too long for DCT: the image does not have enough capacity.")
    return out


def dct_extract(plane, nbits):
    h, w = plane.shape
    bits = []
    for r in range(0, h - 3, 4):
        for c in range(0, w - 3, 4):
            if len(bits) >= nbits:
                return bits[:nbits]
            bits.extend(_dct_block_bits(plane[r:r + 4, c:c + 4]))
    return bits[:nbits]


def _haar_forward_block(a, b, c, d):
    l1, h1 = (a + b) // 2, a - b
    l2, h2 = (c + d) // 2, c - d
    return (l1 + l2) // 2, (h1 + h2) // 2, l1 - l2, h1 - h2


def _haar_inverse_block(ll, hl, lh, hh):
    l1 = ll + (lh + 1) // 2
    l2 = l1 - lh
    h1 = hl + (hh + 1) // 2
    h2 = h1 - hh
    a = l1 + (h1 + 1) // 2
    b = a - h1
    c = l2 + (h2 + 1) // 2
    d = c - h2
    return a, b, c, d


def _haar_in_range(ll, hl, lh, hh):
    return all(0 <= v <= 255 for v in _haar_inverse_block(ll, hl, lh, hh))


def _dwt_block_usable(ll, hl, lh, hh):
    return _haar_in_range(ll, hl, lh, hh + 1) or _haar_in_range(ll, hl, lh, hh - 1)


def dwt_embed(plane, bits):
    out = plane.astype(np.int32)
    h, w = out.shape
    pos, total = 0, len(bits)

    for y in range(0, h - 1, 2):
        for x in range(0, w - 1, 2):
            if pos >= total:
                return out.astype(np.uint8)
            a, b, cc, d = (int(out[y, x]), int(out[y, x + 1]),
                           int(out[y + 1, x]), int(out[y + 1, x + 1]))
            ll, hl, lh, hh = _haar_forward_block(a, b, cc, d)
            if not _dwt_block_usable(ll, hl, lh, hh):
                continue

            base = (hh & ~1) | bits[pos]
            for cand in sorted([base, base + 2, base - 2], key=lambda v: abs(v - hh)):
                px = _haar_inverse_block(ll, hl, lh, cand)
                if all(0 <= v <= 255 for v in px):
                    out[y, x], out[y, x + 1], out[y + 1, x], out[y + 1, x + 1] = px
                    break
            pos += 1

    if pos < total:
        raise ValueError(f"Message too long for DWT: the image does not have enough capacity.")
    return out.astype(np.uint8)


def dwt_extract(plane, nbits):
    pix = plane.astype(np.int32)
    h, w = pix.shape
    bits = []
    for y in range(0, h - 1, 2):
        for x in range(0, w - 1, 2):
            if len(bits) >= nbits:
                return bits
            ll, hl, lh, hh = _haar_forward_block(int(pix[y, x]), int(pix[y, x + 1]),
                                                 int(pix[y + 1, x]), int(pix[y + 1, x + 1]))
            if not _dwt_block_usable(ll, hl, lh, hh):
                continue
            bits.append(hh & 1)
    return bits


IMAGE_TECHNIQUES = {
    "LSB": (lsb_embed, lsb_extract),
    "PVD": (pvd_embed, pvd_extract),
    "DCT": (dct_embed, dct_extract),
    "DWT": (dwt_embed, dwt_extract),
}

TECHNIQUE_INFO = {
    "LSB": "Spatial domain - replaces the last bit of each pixel (1 bit per pixel). Highest capacity.",
    "PVD": "Spatial domain (adaptive) - hides 3 to 7 bits per pixel pair, more in edge areas.",
    "DCT": "Frequency domain - changes parity of quantized DCT coefficients in 4x4 blocks.",
    "DWT": "Wavelet domain - replaces the LSB of the HH sub-band (1-level integer Haar).",
}


def load_carrier(path):
    img = Image.open(path)
    if img.mode != "L":
        img = img.convert("RGB")
    return np.array(img, dtype=np.uint8)


def get_plane(arr):
    return arr if arr.ndim == 2 else arr[:, :, 2].copy()


def put_plane(arr, plane):
    if arr.ndim == 2:
        return plane
    out = arr.copy()
    out[:, :, 2] = plane
    return out


def save_carrier(arr, path):
    if os.path.splitext(path)[1].lower() in (".jpg", ".jpeg"):
        raise ValueError("Please save as PNG or BMP. JPEG is lossy and would destroy the hidden data.")
    Image.fromarray(arr).save(path)


def encode_image(plane, message: bytes, technique: str):
    embed_fn, _ = IMAGE_TECHNIQUES[technique]
    return embed_fn(plane, build_payload_bits(message))


def decode_image(plane, technique: str) -> bytes:
    _, extract_fn = IMAGE_TECHNIQUES[technique]
    return unpack_payload(extract_fn, plane)


def decode_message_bytes(image_path, technique, password=None) -> bytes:
    plane = get_plane(load_carrier(image_path))
    data = decode_image(plane, technique)
    return xor_crypt(data, password) if password else data


def encode_message(cover_path, message_text, technique, out_path, password=None) -> dict:
    arr = load_carrier(cover_path)
    plane = get_plane(arr)

    original = message_text.encode("utf-8")
    payload = xor_crypt(original, password) if password else original

    stego_plane = encode_image(plane, payload, technique)
    save_carrier(put_plane(arr, stego_plane), out_path)

    try:
        recovered = decode_message_bytes(out_path, technique, password)
        verified = (recovered == original)
    except Exception:
        verified = False

    diff = stego_plane.astype(np.int32) - plane.astype(np.int32)
    mse = float(np.mean(diff ** 2))
    psnr = float("inf") if mse == 0 else 10 * math.log10(255.0 ** 2 / mse)
    return {
        "bits": HEADER_BITS + len(payload) * 8,
        "changed": int(np.count_nonzero(diff)),
        "total": int(diff.size),
        "max_diff": int(np.max(np.abs(diff))),
        "mse": mse,
        "psnr": psnr,
        "verified": verified,
    }


def decode_message(image_path, technique, password=None) -> str:
    return decode_message_bytes(image_path, technique, password).decode("utf-8", errors="replace")


class TabHost(ttk.Frame):
    def title(self, *args, **kwargs):
        pass

    def geometry(self, *args, **kwargs):
        pass

    def resizable(self, *args, **kwargs):
        pass


class ImageSteganographyTab(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)

        self.mode_var = tk.StringVar(value="encode")
        self.technique_var = tk.StringVar(value="LSB")
        self.image_path_var = tk.StringVar()
        self.save_path_var = tk.StringVar()
        self.encrypt_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar()

        self.create_widgets()
        self.on_technique_change()
        self.on_mode_change()

    def create_widgets(self):
        tk.Label(self, text="Image Steganography (LSB / PVD / DCT / DWT)",
                 font=("Arial", 14, "bold"), pady=8).pack()

        mode_frame = tk.LabelFrame(self, text=" 1. Choose Mode and Technique ",
                                   font=("Arial", 10, "bold"), padx=10, pady=8)
        mode_frame.pack(fill="x", padx=15, pady=4)

        tk.Label(mode_frame, text="Mode:", font=("Arial", 10)).grid(row=0, column=0, sticky="w", pady=3)
        tk.Radiobutton(mode_frame, text="Encode (hide message)", variable=self.mode_var,
                       value="encode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=1, sticky="w", padx=10)
        tk.Radiobutton(mode_frame, text="Decode (extract message)", variable=self.mode_var,
                       value="decode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=2, sticky="w", padx=10)

        tk.Label(mode_frame, text="Technique:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.technique_combo = ttk.Combobox(mode_frame, textvariable=self.technique_var,
                                            values=list(IMAGE_TECHNIQUES.keys()),
                                            state="readonly", width=12)
        self.technique_combo.grid(row=1, column=1, sticky="w", padx=10, pady=3)
        self.technique_combo.bind("<<ComboboxSelected>>", self.on_technique_change)

        self.info_label = tk.Label(mode_frame, text="", fg="#555555", font=("Arial", 9),
                                   wraplength=560, justify="left")
        self.info_label.grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        file_frame = tk.LabelFrame(self, text=" 2. Choose Files ",
                                   font=("Arial", 10, "bold"), padx=10, pady=8)
        file_frame.pack(fill="x", padx=15, pady=4)
        file_frame.columnconfigure(1, weight=1)

        self.image_label = tk.Label(file_frame, text="Cover image:", font=("Arial", 10))
        self.image_label.grid(row=0, column=0, sticky="w", pady=3)
        tk.Entry(file_frame, textvariable=self.image_path_var, state="readonly",
                 font=("Arial", 10)).grid(row=0, column=1, sticky="ew", padx=8)
        tk.Button(file_frame, text="📁 Browse", command=self.browse_image,
                  bg="#0275d8", fg="white", font=("Arial", 9, "bold")).grid(row=0, column=2)

        self.save_label = tk.Label(file_frame, text="Save stego as:", font=("Arial", 10))
        self.save_label.grid(row=1, column=0, sticky="w", pady=3)
        self.save_entry = tk.Entry(file_frame, textvariable=self.save_path_var,
                                   state="readonly", font=("Arial", 10))
        self.save_entry.grid(row=1, column=1, sticky="ew", padx=8)
        self.save_btn = tk.Button(file_frame, text="💾 Save As", command=self.browse_save,
                                  bg="#0275d8", fg="white", font=("Arial", 9, "bold"))
        self.save_btn.grid(row=1, column=2)

        tk.Label(file_frame, text="Tip: the output is saved as PNG/BMP (lossless). "
                                  "Color images carry the message in the blue channel.",
                 fg="gray", font=("Arial", 8)).grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        msg_frame = tk.LabelFrame(self, text=" 3. Message ",
                                  font=("Arial", 10, "bold"), padx=10, pady=8)
        msg_frame.pack(fill="x", padx=15, pady=4)

        self.message_label = tk.Label(msg_frame, text="Type the message to hide:", font=("Arial", 10))
        self.message_label.pack(anchor="w")
        self.message_text = tk.Text(msg_frame, height=5, font=("Arial", 11))
        self.message_text.pack(fill="x", pady=4)

        enc_frame = tk.LabelFrame(self, text=" 4. Optional Encryption Layer (Bonus) ",
                                  font=("Arial", 10, "bold"), padx=10, pady=8)
        enc_frame.pack(fill="x", padx=15, pady=4)

        tk.Checkbutton(enc_frame, text="Encrypt the message before embedding (XOR stream cipher)",
                       variable=self.encrypt_var, command=self.on_encrypt_toggle,
                       font=("Arial", 10)).grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(enc_frame, text="Password:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.password_entry = tk.Entry(enc_frame, textvariable=self.password_var, show="*",
                                       font=("Arial", 10), width=30, state="disabled")
        self.password_entry.grid(row=1, column=1, sticky="w", padx=8)

        btn_frame = tk.Frame(self)
        btn_frame.pack(fill="x", padx=15, pady=6)
        self.run_btn = tk.Button(btn_frame, text="", command=self.run_action,
                                 bg="#5cb85c", fg="white", font=("Arial", 11, "bold"), pady=5)
        self.run_btn.pack(side="left", fill="x", expand=True)

        report_frame = tk.LabelFrame(self, text=" Result ", font=("Arial", 10, "bold"), padx=10, pady=6)
        report_frame.pack(fill="both", expand=True, padx=15, pady=(4, 10))
        self.report_text = tk.Text(report_frame, height=7, font=("Consolas", 10),
                                   bg="#f7f7f9", state="disabled")
        self.report_text.pack(fill="both", expand=True)

    def on_technique_change(self, event=None):
        self.info_label.config(text=TECHNIQUE_INFO[self.technique_var.get()])

    def on_encrypt_toggle(self):
        self.password_entry.config(state="normal" if self.encrypt_var.get() else "disabled")

    def on_mode_change(self):
        encode = self.mode_var.get() == "encode"
        self.image_label.config(text="Cover image:" if encode else "Stego image:")
        self.message_label.config(
            text="Type the message to hide:" if encode else "Extracted message:")
        self.run_btn.config(text="🔒 Encode (Hide Message)" if encode else "🔍 Decode (Extract Message)",
                            bg="#5cb85c" if encode else "#f0ad4e")
        state = "normal" if encode else "disabled"
        self.save_btn.config(state=state)
        self.save_label.config(fg="black" if encode else "gray")
        self._set_message("")
        self._set_report("")

    def browse_image(self):
        path = filedialog.askopenfilename(
            title="Select an image",
            filetypes=[("Images", "*.png *.bmp *.jpg *.jpeg"), ("All Files", "*.*")])
        if path:
            self.image_path_var.set(path)
            if self.mode_var.get() == "encode":
                base, _ = os.path.splitext(path)
                self.save_path_var.set(f"{base}_{self.technique_var.get().lower()}_stego.png")

    def browse_save(self):
        path = filedialog.asksaveasfilename(
            title="Save the stego image",
            defaultextension=".png",
            filetypes=[("PNG Image", "*.png"), ("BMP Image", "*.bmp")])
        if path:
            self.save_path_var.set(path)

    def _set_message(self, text):
        encode = self.mode_var.get() == "encode"
        self.message_text.config(state="normal")
        self.message_text.delete("1.0", tk.END)
        self.message_text.insert(tk.END, text)
        self.message_text.config(state="normal" if encode else "disabled")

    def _set_report(self, text):
        self.report_text.config(state="normal")
        self.report_text.delete("1.0", tk.END)
        self.report_text.insert(tk.END, text)
        self.report_text.config(state="disabled")

    def _get_password(self):
        if not self.encrypt_var.get():
            return None
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("Warning", "Please type a password or turn encryption off.")
            return False
        return password

    def run_action(self):
        if self.mode_var.get() == "encode":
            self.do_encode()
        else:
            self.do_decode()

    def do_encode(self):
        cover_path = self.image_path_var.get()
        if not cover_path or not os.path.isfile(cover_path):
            messagebox.showwarning("Warning", "Please choose a cover image first!")
            return

        message = self.message_text.get("1.0", "end-1c")
        if not message:
            messagebox.showwarning("Warning", "Please type the message you want to hide!")
            return

        password = self._get_password()
        if password is False:
            return

        out_path = self.save_path_var.get()
        if not out_path:
            self.browse_save()
            out_path = self.save_path_var.get()
            if not out_path:
                return

        technique = self.technique_var.get()
        try:
            self._set_report("Working...")
            self.update_idletasks()
            result = encode_message(cover_path, message, technique, out_path, password)
        except Exception as e:
            self._set_report("")
            messagebox.showerror("Error", f"An error occurred while hiding the message:\n{e}")
            return

        psnr = "inf (image unchanged)" if result["psnr"] == float("inf") else f"{result['psnr']:.2f} dB"
        verdict = ("YES - recovered message matches the original, byte for byte"
                   if result["verified"] else "NO - the recovered message does NOT match!")
        self._set_report(
            f"Technique        : {technique}\n"
            f"Bits embedded    : {result['bits']} (32-bit length header + message)\n"
            f"Pixels changed   : {result['changed']} of {result['total']}\n"
            f"Max |difference| : {result['max_diff']}\n"
            f"MSE / PSNR       : {result['mse']:.4f} / {psnr}\n"
            f"Round-trip OK    : {verdict}\n"
            f"Saved to         : {out_path}")
        if result["verified"]:
            messagebox.showinfo("Success", f"Message hidden and verified.\nSaved at:\n{out_path}")
        else:
            messagebox.showwarning("Warning", "The file was saved, but the round-trip check failed.")

    def do_decode(self):
        stego_path = self.image_path_var.get()
        if not stego_path or not os.path.isfile(stego_path):
            messagebox.showwarning("Warning", "Please choose a stego image first!")
            return

        password = self._get_password()
        if password is False:
            return

        technique = self.technique_var.get()
        try:
            text = decode_message(stego_path, technique, password)
        except Exception as e:
            self._set_message("")
            self._set_report("[No hidden message found using this technique]")
            messagebox.showwarning("Search Result", str(e))
            return

        self._set_message(text)
        self._set_report(f"Technique : {technique}\nExtracted : {len(text.encode('utf-8'))} bytes")
        messagebox.showinfo("Extraction Complete", "The hidden message was extracted successfully!")


import re
import wave
from functools import partial


ZW0, ZW1 = "\u200b", "\u200c"
_WORD_RE = re.compile(r"[A-Za-z]+(?:['\u2019][A-Za-z]+)*")


def _txt_unpack(bits) -> bytes:
    if len(bits) < HEADER_BITS:
        raise ValueError("No hidden message found (not enough hidden bits in this text).")
    length = 0
    for b in bits[:HEADER_BITS]:
        length = (length << 1) | b
    total = HEADER_BITS + length * 8
    if total > len(bits):
        raise ValueError("No valid hidden message found "
                         "(wrong technique, or this text has no hidden data).")
    return bits_to_bytes(bits[HEADER_BITS:total])


def txt_zw_embed(text, bits):
    text = text.replace(ZW0, "").replace(ZW1, "")
    m = re.search(r"\s", text)
    pos = m.start() if m else len(text)
    hidden = "".join(ZW1 if b else ZW0 for b in bits)
    return text[:pos] + hidden + text[pos:]


def txt_zw_extract(text):
    return [1 if ch == ZW1 else 0 for ch in text if ch in (ZW0, ZW1)]


def txt_zw_capacity(text):
    return None


_GAP_RE = re.compile(r"(?<=\S)( +)(?=\S)")


def txt_ws_embed(text, bits):
    gaps = list(_GAP_RE.finditer(text))
    if len(bits) > len(gaps):
        raise ValueError(f"Message too long for Whitespace: need {len(bits)} word gaps, "
                         f"the cover text has only {len(gaps)}.")
    parts, last = [], 0
    for m, b in zip(gaps, bits):
        parts.append(text[last:m.start()])
        parts.append("  " if b else " ")
        last = m.end()
    parts.append(text[last:])
    return "".join(parts)


def txt_ws_extract(text):
    return [1 if len(m.group()) >= 2 else 0 for m in _GAP_RE.finditer(text)]


def txt_ws_capacity(text):
    return len(_GAP_RE.findall(text))


def txt_case_embed(text, bits):
    words = list(_WORD_RE.finditer(text))
    if len(bits) > len(words):
        raise ValueError(f"Message too long for Letter case: need {len(bits)} words, "
                         f"the cover text has only {len(words)}.")
    chars = list(text)
    for m, b in zip(words, bits):
        i = m.start()
        chars[i] = chars[i].upper() if b else chars[i].lower()
    return "".join(chars)


def txt_case_extract(text):
    return [1 if m.group()[0].isupper() else 0 for m in _WORD_RE.finditer(text)]


def txt_case_capacity(text):
    return len(_WORD_RE.findall(text))


TEXT_TECHNIQUES = {
    "Whitespace":  (txt_ws_embed,   txt_ws_extract,   txt_ws_capacity),
    "Zero-width":  (txt_zw_embed,   txt_zw_extract,   txt_zw_capacity),
    "Letter case": (txt_case_embed, txt_case_extract, txt_case_capacity),
}

TEXT_INFO = {
    "Whitespace":  "Family A - one space between words = 0, two spaces = 1. Capacity: 1 bit per word gap.",
    "Zero-width":  "Family A - U+200B = 0, U+200C = 1 (invisible characters). Unlimited capacity, easy to detect by scripts.",
    "Letter case": "Family B - first letter of each word lowercase = 0, UPPERCASE = 1. Capacity: 1 bit per word (most visible).",
}


def load_text(path) -> str:
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        return f.read().replace("\r\n", "\n").replace("\r", "\n")


def save_text(text, path):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def text_decode_bytes(path, technique, password=None) -> bytes:
    _, extract_fn, _ = TEXT_TECHNIQUES[technique]
    data = _txt_unpack(extract_fn(load_text(path)))
    return xor_crypt(data, password) if password else data


def text_encode_message(cover_path, message_text, technique, out_path, password=None) -> dict:
    embed_fn, _, cap_fn = TEXT_TECHNIQUES[technique]
    cover = load_text(cover_path)
    if not cover.strip():
        raise ValueError("The cover text file is empty.")

    original = message_text.encode("utf-8")
    payload = xor_crypt(original, password) if password else original
    bits = build_payload_bits(payload)

    stego = embed_fn(cover, bits)
    save_text(stego, out_path)

    try:
        verified = (text_decode_bytes(out_path, technique, password) == original)
    except Exception:
        verified = False

    return {"bits": len(bits), "capacity": cap_fn(cover),
            "cover_chars": len(cover), "stego_chars": len(stego), "verified": verified}


def text_decode_message(path, technique, password=None) -> str:
    return text_decode_bytes(path, technique, password).decode("utf-8", errors="replace")


def load_wav(path):
    with wave.open(path, "rb") as w:
        params = w.getparams()
        frames = w.readframes(w.getnframes())
    if params.sampwidth == 1:
        samples = np.frombuffer(frames, dtype=np.uint8).copy()
    elif params.sampwidth == 2:
        samples = np.frombuffer(frames, dtype="<i2").astype(np.int16)
    else:
        raise ValueError("Only 8-bit and 16-bit PCM WAV files are supported.")
    return samples, params


def save_wav(samples, params, path):
    dtype = "<i2" if params.sampwidth == 2 else np.uint8
    with wave.open(path, "wb") as w:
        w.setnchannels(params.nchannels)
        w.setsampwidth(params.sampwidth)
        w.setframerate(params.framerate)
        w.writeframes(samples.astype(dtype).tobytes())


def aud_lsb_embed(samples, bits, block=2):
    if len(bits) > samples.size:
        raise ValueError(f"Message too long for LSB: need {len(bits)} samples, "
                         f"the audio has only {samples.size}.")
    out = samples.copy()
    n = len(bits)
    if n:
        out[:n] = ((out[:n] >> 1) << 1) | np.array(bits, dtype=out.dtype)
    return out


def aud_lsb_extract(samples, nbits, block=2):
    return [int(v) & 1 for v in samples[:nbits]]


def _block_parity(blocks):
    nbits = blocks.dtype.itemsize * 8
    v = blocks.astype(np.int64) & ((1 << nbits) - 1)
    ones = np.zeros(v.shape, dtype=np.int64)
    for k in range(nbits):
        ones += (v >> k) & 1
    return ones.sum(axis=1) & 1


def aud_parity_embed(samples, bits, block=2):
    n = len(bits)
    if n > samples.size // block:
        raise ValueError(f"Message too long for Parity coding: need {n} blocks of {block} samples, "
                         f"the audio has only {samples.size // block}.")
    out = samples.copy()
    if n:
        par = _block_parity(out[:n * block].reshape(n, block))
        mismatch = np.nonzero(par != np.array(bits, dtype=np.int64))[0] * block
        out[mismatch] ^= 1
    return out


def aud_parity_extract(samples, nbits, block=2):
    nb = min(samples.size // block, nbits)
    if nb <= 0:
        return []
    return [int(p) for p in _block_parity(samples[:nb * block].reshape(nb, block))]


AUDIO_TECHNIQUES = {
    "LSB":           (aud_lsb_embed,    aud_lsb_extract,    lambda n, b: n),
    "Parity Coding": (aud_parity_embed, aud_parity_extract, lambda n, b: n // b),
}

AUDIO_INFO = {
    "LSB":           "Sample domain - replaces the last bit of each sample (1 bit per sample, change of +-1). Weak against re-encoding.",
    "Parity Coding": "Block domain - the parity of the 1-bits in each block of samples is the secret bit (1 bit per block, at most 1 change per block).",
}


def audio_decode_bytes(path, technique, password=None, block=2) -> bytes:
    samples, _ = load_wav(path)
    _, extract_fn, _ = AUDIO_TECHNIQUES[technique]
    data = unpack_payload(partial(extract_fn, block=block), samples)
    return xor_crypt(data, password) if password else data


def audio_encode_message(cover_path, message_text, technique, out_path, password=None, block=2) -> dict:
    samples, params = load_wav(cover_path)
    embed_fn, _, cap_fn = AUDIO_TECHNIQUES[technique]

    original = message_text.encode("utf-8")
    payload = xor_crypt(original, password) if password else original
    bits = build_payload_bits(payload)

    stego = embed_fn(samples, bits, block=block)
    save_wav(stego, params, out_path)

    try:
        verified = (audio_decode_bytes(out_path, technique, password, block) == original)
    except Exception:
        verified = False

    diff = stego.astype(np.int64) - samples.astype(np.int64)
    mse = float(np.mean(diff ** 2))
    peak = 255.0 if params.sampwidth == 1 else 32767.0
    psnr = float("inf") if mse == 0 else 10 * math.log10(peak ** 2 / mse)
    return {
        "bits": len(bits), "capacity": cap_fn(samples.size, block),
        "changed": int(np.count_nonzero(diff)), "total": int(diff.size),
        "max_diff": int(np.max(np.abs(diff))), "mse": mse, "psnr": psnr, "verified": verified,
        "info": f"{params.sampwidth * 8}-bit, {params.nchannels} ch, {params.framerate} Hz",
    }


def audio_decode_message(path, technique, password=None, block=2) -> str:
    return audio_decode_bytes(path, technique, password, block).decode("utf-8", errors="replace")


class _BaseCarrierTab(ttk.Frame):
    TITLE = ""
    TECHNIQUE_INFO = {}
    COVER_NAME = "Cover file"
    STEGO_NAME = "Stego file"
    OPEN_TYPES = [("All Files", "*.*")]
    SAVE_EXT = ""
    SAVE_TYPES = []
    TIP = ""
    REPORT_LINES = 7

    def __init__(self, parent):
        super().__init__(parent)

        self.mode_var = tk.StringVar(value="encode")
        self.technique_var = tk.StringVar(value=list(self.TECHNIQUE_INFO.keys())[0])
        self.file_path_var = tk.StringVar()
        self.save_path_var = tk.StringVar()
        self.encrypt_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar()

        self.create_widgets()
        self.on_technique_change()
        self.on_mode_change()

    def build_options(self, parent):
        pass

    def technique_changed(self):
        pass

    def get_options(self) -> dict:
        return {}

    def encode(self, cover, message, technique, out_path, password, opts) -> dict:
        raise NotImplementedError

    def decode(self, path, technique, password, opts) -> str:
        raise NotImplementedError

    def format_report(self, technique, result, out_path, opts) -> str:
        raise NotImplementedError

    def create_widgets(self):
        tk.Label(self, text=self.TITLE, font=("Arial", 14, "bold"), pady=8).pack()

        mode_frame = tk.LabelFrame(self, text=" 1. Choose Mode and Technique ",
                                   font=("Arial", 10, "bold"), padx=10, pady=8)
        mode_frame.pack(fill="x", padx=15, pady=4)

        tk.Label(mode_frame, text="Mode:", font=("Arial", 10)).grid(row=0, column=0, sticky="w", pady=3)
        tk.Radiobutton(mode_frame, text="Encode (hide message)", variable=self.mode_var,
                       value="encode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=1, sticky="w", padx=10)
        tk.Radiobutton(mode_frame, text="Decode (extract message)", variable=self.mode_var,
                       value="decode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=2, sticky="w", padx=10)

        tk.Label(mode_frame, text="Technique:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.technique_combo = ttk.Combobox(mode_frame, textvariable=self.technique_var,
                                            values=list(self.TECHNIQUE_INFO.keys()),
                                            state="readonly", width=16)
        self.technique_combo.grid(row=1, column=1, sticky="w", padx=10, pady=3)
        self.technique_combo.bind("<<ComboboxSelected>>", self.on_technique_change)
        self.build_options(mode_frame)

        self.info_label = tk.Label(mode_frame, text="", fg="#555555", font=("Arial", 9),
                                   wraplength=560, justify="left")
        self.info_label.grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        file_frame = tk.LabelFrame(self, text=" 2. Choose Files ",
                                   font=("Arial", 10, "bold"), padx=10, pady=8)
        file_frame.pack(fill="x", padx=15, pady=4)
        file_frame.columnconfigure(1, weight=1)

        self.file_label = tk.Label(file_frame, text="", font=("Arial", 10))
        self.file_label.grid(row=0, column=0, sticky="w", pady=3)
        tk.Entry(file_frame, textvariable=self.file_path_var, state="readonly",
                 font=("Arial", 10)).grid(row=0, column=1, sticky="ew", padx=8)
        tk.Button(file_frame, text="📁 Browse", command=self.browse_file,
                  bg="#0275d8", fg="white", font=("Arial", 9, "bold")).grid(row=0, column=2)

        self.save_label = tk.Label(file_frame, text="Save stego as:", font=("Arial", 10))
        self.save_label.grid(row=1, column=0, sticky="w", pady=3)
        self.save_entry = tk.Entry(file_frame, textvariable=self.save_path_var,
                                   state="readonly", font=("Arial", 10))
        self.save_entry.grid(row=1, column=1, sticky="ew", padx=8)
        self.save_btn = tk.Button(file_frame, text="💾 Save As", command=self.browse_save,
                                  bg="#0275d8", fg="white", font=("Arial", 9, "bold"))
        self.save_btn.grid(row=1, column=2)

        tk.Label(file_frame, text=self.TIP, fg="gray", font=("Arial", 8),
                 wraplength=560, justify="left").grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        msg_frame = tk.LabelFrame(self, text=" 3. Message ",
                                  font=("Arial", 10, "bold"), padx=10, pady=8)
        msg_frame.pack(fill="x", padx=15, pady=4)

        self.message_label = tk.Label(msg_frame, text="Type the message to hide:", font=("Arial", 10))
        self.message_label.pack(anchor="w")
        self.message_text = tk.Text(msg_frame, height=5, font=("Arial", 11))
        self.message_text.pack(fill="x", pady=4)

        enc_frame = tk.LabelFrame(self, text=" 4. Optional Encryption Layer (Bonus) ",
                                  font=("Arial", 10, "bold"), padx=10, pady=8)
        enc_frame.pack(fill="x", padx=15, pady=4)

        tk.Checkbutton(enc_frame, text="Encrypt the message before embedding (XOR stream cipher)",
                       variable=self.encrypt_var, command=self.on_encrypt_toggle,
                       font=("Arial", 10)).grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(enc_frame, text="Password:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.password_entry = tk.Entry(enc_frame, textvariable=self.password_var, show="*",
                                       font=("Arial", 10), width=30, state="disabled")
        self.password_entry.grid(row=1, column=1, sticky="w", padx=8)

        btn_frame = tk.Frame(self)
        btn_frame.pack(fill="x", padx=15, pady=6)
        self.run_btn = tk.Button(btn_frame, text="", command=self.run_action,
                                 bg="#5cb85c", fg="white", font=("Arial", 11, "bold"), pady=5)
        self.run_btn.pack(side="left", fill="x", expand=True)

        report_frame = tk.LabelFrame(self, text=" Result ", font=("Arial", 10, "bold"), padx=10, pady=6)
        report_frame.pack(fill="both", expand=True, padx=15, pady=(4, 10))
        self.report_text = tk.Text(report_frame, height=self.REPORT_LINES, font=("Consolas", 10),
                                   bg="#f7f7f9", state="disabled")
        self.report_text.pack(fill="both", expand=True)

    def on_technique_change(self, event=None):
        self.info_label.config(text=self.TECHNIQUE_INFO[self.technique_var.get()])
        self.technique_changed()

    def on_encrypt_toggle(self):
        self.password_entry.config(state="normal" if self.encrypt_var.get() else "disabled")

    def on_mode_change(self):
        encode = self.mode_var.get() == "encode"
        self.file_label.config(text=f"{self.COVER_NAME}:" if encode else f"{self.STEGO_NAME}:")
        self.message_label.config(
            text="Type the message to hide:" if encode else "Extracted message:")
        self.run_btn.config(text="🔒 Encode (Hide Message)" if encode else "🔍 Decode (Extract Message)",
                            bg="#5cb85c" if encode else "#f0ad4e")
        self.save_btn.config(state="normal" if encode else "disabled")
        self.save_label.config(fg="black" if encode else "gray")
        self._set_message("")
        self._set_report("")

    def browse_file(self):
        path = filedialog.askopenfilename(title=f"Select the {self.COVER_NAME.lower()}",
                                          filetypes=self.OPEN_TYPES)
        if path:
            self.file_path_var.set(path)
            if self.mode_var.get() == "encode":
                base, _ = os.path.splitext(path)
                tag = self.technique_var.get().lower().replace(" ", "_").replace("-", "_")
                self.save_path_var.set(f"{base}_{tag}_stego{self.SAVE_EXT}")

    def browse_save(self):
        path = filedialog.asksaveasfilename(title="Save the stego file",
                                            defaultextension=self.SAVE_EXT,
                                            filetypes=self.SAVE_TYPES)
        if path:
            self.save_path_var.set(path)

    def _set_message(self, text):
        encode = self.mode_var.get() == "encode"
        self.message_text.config(state="normal")
        self.message_text.delete("1.0", tk.END)
        self.message_text.insert(tk.END, text)
        self.message_text.config(state="normal" if encode else "disabled")

    def _set_report(self, text):
        self.report_text.config(state="normal")
        self.report_text.delete("1.0", tk.END)
        self.report_text.insert(tk.END, text)
        self.report_text.config(state="disabled")

    def _get_password(self):
        if not self.encrypt_var.get():
            return None
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("Warning", "Please type a password or turn encryption off.")
            return False
        return password

    def run_action(self):
        if self.mode_var.get() == "encode":
            self.do_encode()
        else:
            self.do_decode()

    def do_encode(self):
        cover_path = self.file_path_var.get()
        if not cover_path or not os.path.isfile(cover_path):
            messagebox.showwarning("Warning", f"Please choose a {self.COVER_NAME.lower()} first!")
            return

        message = self.message_text.get("1.0", "end-1c")
        if not message:
            messagebox.showwarning("Warning", "Please type the message you want to hide!")
            return

        password = self._get_password()
        if password is False:
            return

        out_path = self.save_path_var.get()
        if not out_path:
            self.browse_save()
            out_path = self.save_path_var.get()
            if not out_path:
                return

        technique = self.technique_var.get()
        try:
            opts = self.get_options()
            self._set_report("Working...")
            self.update_idletasks()
            result = self.encode(cover_path, message, technique, out_path, password, opts)
        except Exception as e:
            self._set_report("")
            messagebox.showerror("Error", f"An error occurred while hiding the message:\n{e}")
            return

        self._set_report(self.format_report(technique, result, out_path, opts))
        if result["verified"]:
            messagebox.showinfo("Success", f"Message hidden and verified.\nSaved at:\n{out_path}")
        else:
            messagebox.showwarning("Warning", "The file was saved, but the round-trip check failed.")

    def do_decode(self):
        stego_path = self.file_path_var.get()
        if not stego_path or not os.path.isfile(stego_path):
            messagebox.showwarning("Warning", f"Please choose a {self.STEGO_NAME.lower()} first!")
            return

        password = self._get_password()
        if password is False:
            return

        technique = self.technique_var.get()
        try:
            opts = self.get_options()
            text = self.decode(stego_path, technique, password, opts)
        except Exception as e:
            self._set_message("")
            self._set_report("[No hidden message found using this technique]")
            messagebox.showwarning("Search Result", str(e))
            return

        self._set_message(text)
        self._set_report(f"Technique : {technique}\nExtracted : {len(text.encode('utf-8'))} bytes")
        messagebox.showinfo("Extraction Complete", "The hidden message was extracted successfully!")


class TextSteganographyTab(_BaseCarrierTab):
    TITLE = "Text Steganography (Whitespace / Zero-width / Letter case)"
    TECHNIQUE_INFO = TEXT_INFO
    COVER_NAME = "Cover text"
    STEGO_NAME = "Stego text"
    OPEN_TYPES = [("Text Files", "*.txt"), ("All Files", "*.*")]
    SAVE_EXT = ".txt"
    SAVE_TYPES = [("Text File", "*.txt")]
    TIP = ("Tip: use a .txt cover. Whitespace needs 1 word gap per bit and Letter case needs 1 word per bit "
           "(a 1-character message = 40 bits). Keep the stego file as plain UTF-8 text.")
    REPORT_LINES = 6

    def encode(self, cover, message, technique, out_path, password, opts):
        return text_encode_message(cover, message, technique, out_path, password)

    def decode(self, path, technique, password, opts):
        return text_decode_message(path, technique, password)

    def format_report(self, technique, r, out_path, opts):
        cap = "unlimited" if r["capacity"] is None else f"{r['capacity']} bits"
        verdict = ("YES - recovered message matches the original, byte for byte"
                   if r["verified"] else "NO - the recovered message does NOT match!")
        return (f"Technique        : {technique}\n"
                f"Bits embedded    : {r['bits']} (32-bit length header + message)  |  Capacity: {cap}\n"
                f"Characters       : {r['cover_chars']} (cover) -> {r['stego_chars']} (stego)\n"
                f"Round-trip OK    : {verdict}\n"
                f"Saved to         : {out_path}")


class AudioSteganographyTab(_BaseCarrierTab):
    TITLE = "Audio Steganography (LSB / Parity Coding)"
    TECHNIQUE_INFO = AUDIO_INFO
    COVER_NAME = "Cover audio"
    STEGO_NAME = "Stego audio"
    OPEN_TYPES = [("WAV Audio", "*.wav")]
    SAVE_EXT = ".wav"
    SAVE_TYPES = [("WAV Audio", "*.wav")]
    TIP = ("Tip: 8-bit or 16-bit PCM WAV only. Save as WAV (lossless) - MP3 or re-sampling would wipe the hidden bits. "
           "For Parity Coding, decode with the same block size used to encode.")
    REPORT_LINES = 8

    def build_options(self, parent):
        box = tk.Frame(parent)
        box.grid(row=1, column=2, sticky="w", padx=10)
        tk.Label(box, text="Block size:", font=("Arial", 10)).pack(side="left")
        self.block_var = tk.StringVar(value="2")
        self.block_spin = tk.Spinbox(box, from_=2, to=16, width=4, textvariable=self.block_var,
                                     font=("Arial", 10))
        self.block_spin.pack(side="left", padx=4)

    def technique_changed(self):
        self.block_spin.config(state="normal" if self.technique_var.get() == "Parity Coding" else "disabled")

    def get_options(self):
        if self.technique_var.get() != "Parity Coding":
            return {"block": 2}
        try:
            block = int(self.block_var.get())
        except ValueError:
            block = 0
        if not 2 <= block <= 16:
            raise ValueError("Block size must be a whole number between 2 and 16.")
        return {"block": block}

    def encode(self, cover, message, technique, out_path, password, opts):
        return audio_encode_message(cover, message, technique, out_path, password, opts["block"])

    def decode(self, path, technique, password, opts):
        return audio_decode_message(path, technique, password, opts["block"])

    def format_report(self, technique, r, out_path, opts):
        psnr = "inf (audio unchanged)" if r["psnr"] == float("inf") else f"{r['psnr']:.2f} dB"
        verdict = ("YES - recovered message matches the original, byte for byte"
                   if r["verified"] else "NO - the recovered message does NOT match!")
        extra = f" (block size {opts['block']})" if technique == "Parity Coding" else ""
        return (f"Technique        : {technique}{extra}\n"
                f"Audio            : {r['info']}, {r['total']} samples\n"
                f"Bits embedded    : {r['bits']} (32-bit length header + message)  |  Capacity: {r['capacity']} bits\n"
                f"Samples changed  : {r['changed']} of {r['total']}\n"
                f"Max |difference| : {r['max_diff']}\n"
                f"MSE / PSNR       : {r['mse']:.4f} / {psnr}\n"
                f"Round-trip OK    : {verdict}\n"
                f"Saved to         : {out_path}")


# ======================================================================
#  VIDEO STEGANOGRAPHY TAB  (Frame-LSB)  --  NEW
#  Requires:  pip install opencv-python
#  Heavy work runs in a background thread, so the window never freezes.
# ======================================================================
import cv2
import threading
import queue


VIDEO_CHANNEL = 2          # OpenCV frames are BGR -> index 2 = R channel


def _video_open(path):
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        raise ValueError("Could not open the video file.")
    return cap


def video_info(path):
    cap = _video_open(path)
    n = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
    cap.release()
    return n, w, h, fps


def video_capacity(path) -> int:
    """Total bits the video can hold: 1 bit per R-channel pixel, in every frame."""
    n, w, h, _ = video_info(path)
    return n * w * h


def video_lsb_embed(cover_path, out_path, bits, fourcc, fast=True, progress=None, label=""):
    """Write the bits into the R-channel LSBs of consecutive frames.
    fast=True  -> stop writing once the message is fully embedded (short output video).
    fast=False -> copy all the remaining frames untouched (slower, bigger file)."""
    n, w, h, fps = video_info(cover_path)
    capacity = n * w * h
    if len(bits) > capacity:
        raise ValueError(f"Message too long for Video LSB: need {len(bits)} bits, "
                         f"the video can hold only {capacity} bits.")

    cap = _video_open(cover_path)
    writer = cv2.VideoWriter(out_path, fourcc, fps, (w, h), True)
    if not writer.isOpened():
        cap.release()
        raise RuntimeError("Could not open the video writer for this codec.")

    bit_arr = np.array(bits, dtype=np.uint8)
    total_bits = len(bit_arr)
    pos, frames_used, written, changed, sq_sum = 0, 0, 0, 0, 0
    try:
        while True:
            if fast and pos >= total_bits:
                break
            ok, frame = cap.read()
            if not ok:
                break
            if pos < total_bits:
                fh, fw = frame.shape[:2]
                r = frame[:, :, VIDEO_CHANNEL].reshape(-1)
                k = min(total_bits - pos, r.size)
                new = r.copy()
                new[:k] = (r[:k] & 0xFE) | bit_arr[pos:pos + k]
                diff = new.astype(np.int16) - r.astype(np.int16)
                changed += int(np.count_nonzero(diff))
                sq_sum += int((diff.astype(np.int64) ** 2).sum())
                frame[:, :, VIDEO_CHANNEL] = new.reshape(fh, fw)
                pos += k
                frames_used += 1
            writer.write(frame)
            written += 1
            if progress and written % 5 == 0:
                progress(f"{label}Encoding... frame {written}"
                         f"{'' if fast else f' of {n}'}  ({pos}/{total_bits} bits hidden)")
    finally:
        cap.release()
        writer.release()

    if pos < total_bits:
        raise ValueError("Message too long for Video LSB: the video ran out of frames.")
    return {"frames_total": n, "frames_used": frames_used, "frames_written": written,
            "changed": changed, "sq_sum": sq_sum, "size": (w, h), "fps": fps,
            "capacity": capacity}


def video_lsb_extract(path, progress=None) -> bytes:
    """Read the R-channel LSBs of the frames in order, regroup into bytes."""
    n, w, h, _ = video_info(path)
    capacity = n * w * h
    cap = _video_open(path)

    chunks, have, need, header_done, frames = [], 0, HEADER_BITS, False, 0
    try:
        while have < need:
            ok, frame = cap.read()
            if not ok:
                break
            r = (frame[:, :, VIDEO_CHANNEL].reshape(-1) & 1).astype(np.uint8)
            chunks.append(r)
            have += r.size
            frames += 1
            if progress and frames % 5 == 0:
                progress(f"Decoding... frame {frames}")

            if not header_done and have >= HEADER_BITS:
                head = np.concatenate(chunks)[:HEADER_BITS]
                length = 0
                for b in head.tolist():
                    length = (length << 1) | b
                if length * 8 > capacity:
                    raise ValueError("No valid hidden message found "
                                     "(wrong technique, or this video has no hidden data).")
                need = HEADER_BITS + length * 8
                header_done = True
    finally:
        cap.release()

    if not header_done or have < need:
        raise ValueError("No valid hidden message found "
                         "(wrong technique, or this video has no hidden data).")

    all_bits = np.concatenate(chunks)[HEADER_BITS:need]
    return bytes(np.packbits(all_bits).tobytes())


# Lossless codecs to try (first one that survives the round-trip check wins)
VIDEO_CODECS = [("FFV1", "FFV1"), ("HFYU", "HuffYUV"), ("DIB ", "Raw (uncompressed)")]


def video_decode_bytes(path, password=None, progress=None) -> bytes:
    data = video_lsb_extract(path, progress)
    return xor_crypt(data, password) if password else data


def video_encode_message(cover_path, message_text, out_path, password=None,
                         fast=True, progress=None) -> dict:
    original = message_text.encode("utf-8")
    payload = xor_crypt(original, password) if password else original
    bits = build_payload_bits(payload)

    last_err, stats, used_codec, verified = None, None, "", False
    for code, name in VIDEO_CODECS:
        try:
            stats = video_lsb_embed(cover_path, out_path, bits,
                                    cv2.VideoWriter_fourcc(*code), fast, progress,
                                    label=f"[{name}] ")
        except ValueError:
            raise                      # capacity problem: no codec can fix it
        except Exception as e:         # codec not available -> try the next one
            last_err = e
            continue
        if progress:
            progress(f"[{name}] Verifying round-trip...")
        try:
            ok = (video_decode_bytes(out_path, password) == original)
        except Exception:
            ok = False
        used_codec = name
        verified = ok
        if ok:
            break

    if stats is None:
        raise RuntimeError(f"No lossless codec could be used by OpenCV on this machine: {last_err}")

    total_px = stats["frames_written"] * stats["size"][0] * stats["size"][1]
    mse = stats["sq_sum"] / total_px if total_px else 0.0
    psnr = float("inf") if mse == 0 else 10 * math.log10(255.0 ** 2 / mse)
    stats.update({"bits": len(bits), "mse": mse, "psnr": psnr,
                  "verified": verified, "codec": used_codec})
    return stats


def video_decode_message(path, password=None, progress=None) -> str:
    return video_decode_bytes(path, password, progress).decode("utf-8", errors="replace")


VIDEO_INFO = {
    "Frame LSB": "Frame domain - replaces the last bit of the R channel of every pixel, frame after frame "
                 "(1 bit per pixel). The message keeps flowing into the next frame when one is full.",
}


class VideoSteganographyTab(_BaseCarrierTab):
    TITLE = "Video Steganography (Frame LSB)"
    TECHNIQUE_INFO = VIDEO_INFO
    COVER_NAME = "Cover video"
    STEGO_NAME = "Stego video"
    OPEN_TYPES = [("Video Files", "*.avi *.mp4 *.mov *.mkv"), ("All Files", "*.*")]
    SAVE_EXT = ".avi"
    SAVE_TYPES = [("AVI Video (lossless)", "*.avi")]
    TIP = ("Tip: the stego video is saved as a LOSSLESS .avi (FFV1 / HuffYUV / raw). Never re-encode it "
           "to MP4 or upload it to a site that re-compresses it - that would wipe the hidden bits.")
    REPORT_LINES = 8

    def build_options(self, parent):
        self.fast_var = tk.BooleanVar(value=True)
        tk.Checkbutton(parent, text="Fast mode: save only the frames that carry the message "
                                    "(much faster, shorter output video)",
                       variable=self.fast_var, font=("Arial", 9)
                       ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))

    def get_options(self):
        return {"fast": self.fast_var.get()}

    # ---- background-thread plumbing (keeps the window responsive) ----
    def _start_job(self, work, on_done):
        self._jobs = queue.Queue()
        self.run_btn.config(state="disabled")

        def target():
            try:
                result = work(lambda text: self._jobs.put(("progress", text)))
                self._jobs.put(("done", result))
            except Exception as e:
                self._jobs.put(("error", e))

        threading.Thread(target=target, daemon=True).start()
        self.after(100, lambda: self._poll_job(on_done))

    def _poll_job(self, on_done):
        try:
            while True:
                kind, value = self._jobs.get_nowait()
                if kind == "progress":
                    self._set_report(value)
                else:
                    self.run_btn.config(state="normal")
                    on_done(kind, value)
                    return
        except queue.Empty:
            pass
        self.after(100, lambda: self._poll_job(on_done))

    def do_encode(self):
        cover_path = self.file_path_var.get()
        if not cover_path or not os.path.isfile(cover_path):
            messagebox.showwarning("Warning", "Please choose a cover video first!")
            return

        message = self.message_text.get("1.0", "end-1c")
        if not message:
            messagebox.showwarning("Warning", "Please type the message you want to hide!")
            return

        password = self._get_password()
        if password is False:
            return

        out_path = self.save_path_var.get()
        if not out_path:
            self.browse_save()
            out_path = self.save_path_var.get()
            if not out_path:
                return

        technique = self.technique_var.get()
        opts = self.get_options()
        self._set_report("Working... (running in the background)")

        def work(progress):
            return video_encode_message(cover_path, message, out_path, password,
                                        opts["fast"], progress)

        def done(kind, value):
            if kind == "error":
                self._set_report("")
                messagebox.showerror("Error", f"An error occurred while hiding the message:\n{value}")
                return
            self._set_report(self.format_report(technique, value, out_path, opts))
            if value["verified"]:
                messagebox.showinfo("Success", f"Message hidden and verified.\nSaved at:\n{out_path}")
            else:
                messagebox.showwarning("Warning", "The file was saved, but the round-trip check failed.")

        self._start_job(work, done)

    def do_decode(self):
        stego_path = self.file_path_var.get()
        if not stego_path or not os.path.isfile(stego_path):
            messagebox.showwarning("Warning", "Please choose a stego video first!")
            return

        password = self._get_password()
        if password is False:
            return

        technique = self.technique_var.get()
        self._set_report("Working... (running in the background)")

        def work(progress):
            return video_decode_message(stego_path, password, progress)

        def done(kind, value):
            if kind == "error":
                self._set_message("")
                self._set_report("[No hidden message found using this technique]")
                messagebox.showwarning("Search Result", str(value))
                return
            self._set_message(value)
            self._set_report(f"Technique : {technique}\nExtracted : {len(value.encode('utf-8'))} bytes")
            messagebox.showinfo("Extraction Complete", "The hidden message was extracted successfully!")

        self._start_job(work, done)

    def encode(self, cover, message, technique, out_path, password, opts):
        return video_encode_message(cover, message, out_path, password, opts["fast"])

    def decode(self, path, technique, password, opts):
        return video_decode_message(path, password)

    def format_report(self, technique, r, out_path, opts):
        psnr = "inf (video unchanged)" if r["psnr"] == float("inf") else f"{r['psnr']:.2f} dB"
        verdict = ("YES - recovered message matches the original, byte for byte"
                   if r["verified"] else "NO - the recovered message does NOT match!")
        return (f"Technique        : {technique}  (codec: {r['codec']})\n"
                f"Video            : {r['size'][0]}x{r['size'][1]}, {r['fps']:.2f} fps, "
                f"{r['frames_total']} frames (cover)\n"
                f"Bits embedded    : {r['bits']} (32-bit length header + message)  |  Capacity: {r['capacity']} bits\n"
                f"Frames           : {r['frames_used']} carry data, {r['frames_written']} written\n"
                f"Pixels changed   : {r['changed']}\n"
                f"MSE / PSNR       : {r['mse']:.6f} / {psnr}\n"
                f"Round-trip OK    : {verdict}\n"
                f"Saved to         : {out_path}")


def main():
    root = tk.Tk()
    root.title("Steganography Toolkit")
    root.geometry("700x800")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True)

    tab_injection = TabHost(notebook)
    notebook.add(tab_injection, text="  Injection Techniques  ")
    SteganographyApp(tab_injection)

    tab_image = ImageSteganographyTab(notebook)
    notebook.add(tab_image, text="  Image Steganography  ")

    tab_text = TextSteganographyTab(notebook)
    notebook.add(tab_text, text="  Text Steganography  ")

    tab_audio = AudioSteganographyTab(notebook)
    notebook.add(tab_audio, text="  Audio Steganography  ")

    tab_video = VideoSteganographyTab(notebook)
    notebook.add(tab_video, text="  Video Steganography  ")

    # NEW: CNN & Autoencoder (machine-learning) steganography - lives in cnn_stego.py
    try:
        from cnn_stego import CNNSteganographyTab
        tab_cnn = CNNSteganographyTab(notebook)
        notebook.add(tab_cnn, text="  CNN Autoencoder (ML)  ")
    except Exception as e:      # missing torch / reedsolo must not break the other tabs
        messagebox.showwarning("CNN tab not loaded", f"The CNN Autoencoder tab could not be loaded:\n{e}")

    root.mainloop()


if __name__ == "__main__":
    main()