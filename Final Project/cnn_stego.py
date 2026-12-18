"""
cnn_stego.py  -  CNN & Autoencoder steganography  (Technique 1 of the homework)

An Encoder-Decoder pair of fully-convolutional networks trained together
(HiDDeN / SteganoGAN style, but without the GAN critic):

    cover image (3xHxW) + message plane (1xHxW) --Encoder--> stego image (3xHxW)
    stego image (quantised to 8-bit)            --Decoder--> bit logits  (1xHxW)

Neural networks are probabilistic, so a few bits can flip.  To make the round trip
EXACT (byte for byte) the message is wrapped like this:

    message -> [optional AES-256-GCM] -> flag + data + CRC32 -> Reed-Solomon (32 parity bytes / 255)
            -> bits -> repeated over the whole image (soft-voting at decode time)

Needs:  pip install torch reedsolo pillow numpy      (+ cryptography for the AES bonus)

Use inside the toolkit:
    from cnn_stego import CNNSteganographyTab
    notebook.add(CNNSteganographyTab(notebook), text="  CNN Autoencoder  ")
"""
import os
import math
import queue
import struct
import threading
import hashlib
import zlib

import numpy as np
from PIL import Image

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import torch
    import torch.nn as nn
    TORCH_OK, TORCH_ERR = True, ""
except Exception as _e:                      # pragma: no cover
    torch, nn = None, None
    TORCH_OK, TORCH_ERR = False, str(_e)

try:
    import reedsolo
    RS_OK, RS_ERR = True, ""
except Exception as _e:                      # pragma: no cover
    reedsolo = None
    RS_OK, RS_ERR = False, str(_e)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    AES_OK = True
except Exception:                            # pragma: no cover
    AESGCM, InvalidTag, AES_OK = None, None, False


# ----------------------------------------------------------------------
#  Constants
# ----------------------------------------------------------------------
CH = 24                    # channels of the conv layers
ALPHA = 0.05               # max |change| per pixel the encoder may make (0..1 scale)
HALO = 16                  # overlap used when an image is processed in tiles (> receptive field)
TILE = 256
LAYOUT_SEED = 20240607     # fixed secret layout of message bits over the pixels

BODY_NSYM = 32             # Reed-Solomon parity bytes per 255-byte block (fixes up to 16 bad bytes)
HDR_NSYM = 12
HDR_BYTES = 4              # coded-body length (uint32)
HDR_BITS = (HDR_BYTES + HDR_NSYM) * 8
HDR_REP = 25               # the header is repeated 25 times (soft-voting)
HDR_PIXELS = HDR_BITS * HDR_REP

MIN_SIDE = 32
DEFAULT_WEIGHTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cnn_stego_weights.pt")


def _require_deps(need_aes=False):
    if not TORCH_OK:
        raise RuntimeError(f"PyTorch is not installed ({TORCH_ERR}).  Run:  pip install torch")
    if not RS_OK:
        raise RuntimeError(f"reedsolo is not installed ({RS_ERR}).  Run:  pip install reedsolo")
    if need_aes and not AES_OK:
        raise RuntimeError("The 'cryptography' package is needed for AES.  Run:  pip install cryptography")


# ----------------------------------------------------------------------
#  The networks
# ----------------------------------------------------------------------
if TORCH_OK:
    def _cbr(i, o):
        return nn.Sequential(nn.Conv2d(i, o, 3, padding=1), nn.BatchNorm2d(o), nn.ReLU(inplace=True))

    class Encoder(nn.Module):
        """cover + message plane -> stego.  Predicts a small residual added to the cover."""

        def __init__(self, ch=CH, alpha=ALPHA):
            super().__init__()
            self.alpha = alpha
            self.feat = nn.Sequential(_cbr(3, ch), _cbr(ch, ch))
            self.fuse = nn.Sequential(_cbr(ch + 1 + 3, ch), _cbr(ch, ch))
            self.out = nn.Conv2d(ch, 3, 1)

        def forward(self, cover, msg):
            f = self.feat(cover)
            x = self.fuse(torch.cat([f, msg * 2 - 1, cover], dim=1))
            res = torch.tanh(self.out(x)) * self.alpha
            return (cover + res).clamp(0.0, 1.0)

    class Decoder(nn.Module):
        """stego -> logits of the hidden bit at every pixel."""

        def __init__(self, ch=CH):
            super().__init__()
            self.net = nn.Sequential(_cbr(3, ch), _cbr(ch, ch), _cbr(ch, ch), _cbr(ch, ch),
                                     _cbr(ch, ch), _cbr(ch, ch), nn.Conv2d(ch, 1, 1))

        def forward(self, x):
            return self.net(x)

    class StegoModel:
        def __init__(self, ch=CH, alpha=ALPHA):
            self.ch, self.alpha = ch, alpha
            self.enc, self.dec = Encoder(ch, alpha), Decoder(ch)

        def eval(self):
            self.enc.eval()
            self.dec.eval()
            return self

        def to(self, device):
            self.enc.to(device)
            self.dec.to(device)
            return self

        def save(self, path, meta=None):
            torch.save({"enc": self.enc.state_dict(), "dec": self.dec.state_dict(),
                        "ch": self.ch, "alpha": self.alpha, "meta": meta or {}}, path)

        @staticmethod
        def load(path):
            ck = torch.load(path, map_location="cpu", weights_only=True)
            m = StegoModel(ck["ch"], ck["alpha"])
            m.enc.load_state_dict(ck["enc"])
            m.dec.load_state_dict(ck["dec"])
            return m.eval()


_MODEL_CACHE = {}


def get_model(path=None, reload=False):
    _require_deps()
    path = os.path.abspath(path or DEFAULT_WEIGHTS)
    if reload or path not in _MODEL_CACHE:
        if not os.path.isfile(path):
            raise FileNotFoundError(
                f"No trained model found at:\n{path}\n\nTrain one first (button 'Train model') "
                f"or load a weights file.")
        _MODEL_CACHE[path] = StegoModel.load(path)
    return _MODEL_CACHE[path]


# ----------------------------------------------------------------------
#  Bits / Reed-Solomon / CRC / AES   (all the "make it exact" machinery)
# ----------------------------------------------------------------------
def bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bits_to_bytes(bits) -> bytes:
    return np.packbits(np.asarray(bits, dtype=np.uint8)).tobytes()


def rs_encode(data: bytes, nsym: int) -> bytes:
    return bytes(reedsolo.RSCodec(nsym).encode(data))


def rs_decode(data: bytes, nsym: int):
    """returns (decoded bytes, number of corrected byte errors)"""
    dec, _full, errata = reedsolo.RSCodec(nsym).decode(data)
    return bytes(dec), len(errata)


def rs_coded_len(n: int, nsym: int) -> int:
    k = 255 - nsym
    return n + nsym * (-(-n // k)) if n else 0


AES_OVERHEAD = 16 + 12 + 16      # salt + nonce + GCM tag


def _aes_encrypt(data: bytes, password: str) -> bytes:
    _require_deps(need_aes=True)
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, 32)
    return salt + nonce + AESGCM(key).encrypt(nonce, data, None)


def _aes_decrypt(blob: bytes, password: str) -> bytes:
    _require_deps(need_aes=True)
    if len(blob) < AES_OVERHEAD:
        raise ValueError("Corrupted encrypted message.")
    salt, nonce, ct = blob[:16], blob[16:28], blob[28:]
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, 32)
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag:
        raise ValueError("Wrong password (AES-GCM authentication failed).")


def build_body(message: bytes, password=None) -> bytes:
    """flag(1) + data + CRC32(4)   -- data is AES-GCM encrypted when a password is given"""
    if password:
        raw = b"\x01" + _aes_encrypt(message, password)
    else:
        raw = b"\x00" + message
    return raw + struct.pack(">I", zlib.crc32(raw) & 0xFFFFFFFF)


def parse_body(body: bytes, password=None) -> bytes:
    if len(body) < 5:
        raise ValueError("No valid hidden message found.")
    raw, crc = body[:-4], struct.unpack(">I", body[-4:])[0]
    if zlib.crc32(raw) & 0xFFFFFFFF != crc:
        raise ValueError("The hidden data is damaged (CRC mismatch).")
    if raw[0] == 1:
        if not password:
            raise ValueError("This message is encrypted - please enter the password.")
        return _aes_decrypt(raw[1:], password)
    return raw[1:]


def max_message_bytes(h, w, encrypted=False) -> int:
    """largest plain message that still fits (repetition factor 1)."""
    coded_max = (h * w - HDR_PIXELS) // 8
    overhead = 1 + 4 + (AES_OVERHEAD if encrypted else 0)
    lo, hi = 0, max(coded_max, 0)
    while lo < hi:                               # biggest raw size whose RS-coded size fits
        mid = (lo + hi + 1) // 2
        if rs_coded_len(mid, BODY_NSYM) <= coded_max:
            lo = mid
        else:
            hi = mid - 1
    return max(lo - overhead, 0)


# ----------------------------------------------------------------------
#  Message plane layout  (which pixel carries which coded bit)
# ----------------------------------------------------------------------
def _perm(n):
    return np.random.RandomState(LAYOUT_SEED).permutation(n)       # frozen algorithm


def build_plane(h, w, header_bits, body_bits):
    pos = _perm(h * w)
    plane = np.zeros(h * w, dtype=np.uint8)
    plane[pos[:HDR_PIXELS]] = np.tile(header_bits, HDR_REP)
    body_pixels = h * w - HDR_PIXELS
    plane[pos[HDR_PIXELS:]] = body_bits[np.arange(body_pixels) % len(body_bits)]
    return plane.reshape(h, w)


def read_plane(logits, h, w):
    """logits (h*w, flat in image order) -> (coded body bytes, stats).  Soft-vote over repeats."""
    pos = _perm(h * w)
    lg = logits.reshape(-1)[pos].astype(np.float64)

    hdr = lg[:HDR_PIXELS].reshape(HDR_REP, HDR_BITS).mean(axis=0)
    try:
        hdr_bytes, _ = rs_decode(bits_to_bytes(hdr > 0), HDR_NSYM)
        nbytes = struct.unpack(">I", hdr_bytes)[0]
    except Exception:
        raise ValueError("No hidden message found (wrong model / not a CNN stego image).")

    body_pixels = h * w - HDR_PIXELS
    n = nbytes * 8
    if n == 0 or n > body_pixels:
        raise ValueError("No valid hidden message found (wrong model / not a CNN stego image).")

    idx = np.arange(body_pixels) % n
    votes = np.bincount(idx, weights=lg[HDR_PIXELS:], minlength=n)
    return bits_to_bytes(votes > 0), {"coded_bytes": nbytes, "repeat": body_pixels / n,
                                     "pixel_logits": lg[HDR_PIXELS:], "idx": idx, "votes": votes}


# ----------------------------------------------------------------------
#  Running the networks on any image size (tiles with overlap)
# ----------------------------------------------------------------------
def _tiled(fn, tensors, h, w, out_ch):
    out = torch.zeros(1, out_ch, h, w)
    for y0 in range(0, h, TILE):
        for x0 in range(0, w, TILE):
            y1, x1 = min(y0 + TILE, h), min(x0 + TILE, w)
            ya, yb = max(y0 - HALO, 0), min(y1 + HALO, h)
            xa, xb = max(x0 - HALO, 0), min(x1 + HALO, w)
            o = fn(*[t[:, :, ya:yb, xa:xb] for t in tensors])
            out[:, :, y0:y1, x0:x1] = o[:, :, y0 - ya:y1 - ya, x0 - xa:x1 - xa]
    return out


def run_encoder(model, cover_u8, plane):
    h, w = plane.shape
    cover = torch.from_numpy(cover_u8).permute(2, 0, 1).float().unsqueeze(0) / 255.0
    msg = torch.from_numpy(plane).float().reshape(1, 1, h, w)
    with torch.no_grad():
        stego = _tiled(model.enc, [cover, msg], h, w, 3)
    return np.rint(stego.clamp(0, 1).squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)


def run_decoder(model, stego_u8):
    h, w = stego_u8.shape[:2]
    x = torch.from_numpy(stego_u8).permute(2, 0, 1).float().unsqueeze(0) / 255.0
    with torch.no_grad():
        lg = _tiled(model.dec, [x], h, w, 1)
    return lg.reshape(-1).numpy()


# ----------------------------------------------------------------------
#  Encode / Decode  (public API)
# ----------------------------------------------------------------------
def load_rgb(path):
    return np.array(Image.open(path).convert("RGB"), dtype=np.uint8)


def cnn_decode(image_path, password=None, model=None, progress=None) -> bytes:
    _require_deps()
    model = model or get_model()
    img = load_rgb(image_path)
    h, w = img.shape[:2]
    if h < MIN_SIDE or w < MIN_SIDE:
        raise ValueError("Image too small.")
    if progress:
        progress("Running the Decoder CNN...")
    logits = run_decoder(model, img)
    body_rs, st = read_plane(logits, h, w)
    body, _fixed = rs_decode(body_rs, BODY_NSYM)
    return parse_body(body, password)


def cnn_encode(cover_path, message: bytes, out_path, password=None, model=None, progress=None) -> dict:
    _require_deps(need_aes=bool(password))
    model = model or get_model()
    if os.path.splitext(out_path)[1].lower() not in (".png", ".bmp"):
        raise ValueError("Please save the stego image as PNG or BMP (lossless). "
                         "JPEG would destroy the hidden data.")
    cover = load_rgb(cover_path)
    h, w = cover.shape[:2]
    if h < MIN_SIDE or w < MIN_SIDE:
        raise ValueError(f"Cover image too small (minimum {MIN_SIDE}x{MIN_SIDE}).")

    body = build_body(message, password)
    coded = rs_encode(body, BODY_NSYM)
    body_pixels = h * w - HDR_PIXELS
    if len(coded) * 8 > body_pixels:
        raise ValueError(
            f"Message too long for this image: it needs {len(coded) * 8} pixels but only "
            f"{max(body_pixels, 0)} are available.\n"
            f"Maximum message size for this image: {max_message_bytes(h, w, bool(password))} bytes "
            f"(use a bigger image or a shorter message).")

    header = rs_encode(struct.pack(">I", len(coded)), HDR_NSYM)
    plane = build_plane(h, w, bytes_to_bits(header), bytes_to_bits(coded))

    if progress:
        progress("Running the Encoder CNN...")
    stego = run_encoder(model, cover, plane)
    Image.fromarray(stego).save(out_path)

    if progress:
        progress("Verifying round trip (decoding the saved file)...")
    stego_disk = load_rgb(out_path)
    logits = run_decoder(model, stego_disk)

    pix_acc, vote_acc, corrected, verified, why = float("nan"), float("nan"), 0, False, ""
    try:
        body_rs, st = read_plane(logits, h, w)
        coded_bits = bytes_to_bits(coded)
        pix_pred = (st["pixel_logits"] > 0).astype(np.uint8)
        pix_acc = float(np.mean(pix_pred == coded_bits[st["idx"]]))
        vote_acc = float(np.mean(bytes_to_bits(body_rs) == coded_bits))
        dec_body, corrected = rs_decode(body_rs, BODY_NSYM)
        verified = parse_body(dec_body, password) == message
    except Exception as e:
        why = str(e)

    diff = stego.astype(np.int32) - cover.astype(np.int32)
    mse = float(np.mean(diff ** 2))
    psnr = float("inf") if mse == 0 else 10 * math.log10(255.0 ** 2 / mse)
    return {
        "size": (w, h), "message_bytes": len(message), "body_bytes": len(body),
        "coded_bytes": len(coded), "repeat": body_pixels / (len(coded) * 8),
        "capacity": max_message_bytes(h, w, bool(password)),
        "pixel_acc": pix_acc, "vote_acc": vote_acc, "rs_corrected": corrected,
        "changed": int(np.count_nonzero(np.any(diff != 0, axis=2))), "pixels": h * w,
        "max_diff": int(np.abs(diff).max()), "mse": mse, "psnr": psnr,
        "verified": verified, "why": why, "encrypted": bool(password),
    }


# ----------------------------------------------------------------------
#  Training
# ----------------------------------------------------------------------
def _upsample_noise(rng, size, grid):
    small = rng.random((grid, grid, 3)).astype(np.float32)
    im = Image.fromarray((small * 255).astype(np.uint8)).resize((size, size), Image.BICUBIC)
    return np.asarray(im, dtype=np.float32) / 255.0


def synthetic_image(rng, size=128):
    """Cheap random cover images (gradients, textures, noise, shapes) to widen the training set."""
    kind = int(rng.integers(0, 6))
    if kind == 0:                                      # smooth colour fields
        img = _upsample_noise(rng, size, int(rng.integers(2, 6)))
    elif kind == 1:                                    # multi-scale texture
        img = sum(_upsample_noise(rng, size, g) * a for g, a in ((4, .5), (12, .3), (32, .2)))
    elif kind == 2:                                    # shapes with sharp edges
        img = np.tile(rng.random(3).astype(np.float32), (size, size, 1))
        for _ in range(int(rng.integers(3, 12))):
            x0, y0 = rng.integers(0, size - 8, 2)
            x1, y1 = x0 + rng.integers(8, size // 2), y0 + rng.integers(8, size // 2)
            img[y0:y1, x0:x1] = rng.random(3)
    elif kind == 3:                                    # photo-like: smooth + sensor noise
        img = _upsample_noise(rng, size, 6) + rng.normal(0, rng.uniform(.01, .08), (size, size, 3))
    elif kind == 4:                                    # stripes / sinusoids
        yy, xx = np.mgrid[0:size, 0:size].astype(np.float32)
        a, b = rng.uniform(.05, 1.2, 2)
        pat = .5 + .5 * np.sin(a * xx + b * yy + rng.uniform(0, 6))
        img = np.stack([pat * rng.uniform(.3, 1) for _ in range(3)], axis=-1)
    else:                                              # strong high-frequency texture
        img = _upsample_noise(rng, size, int(rng.integers(40, size))) * rng.uniform(.4, 1)
    return (np.clip(img, 0, 1) * 255).astype(np.uint8)


def list_images(folder, limit=400):
    exts = (".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff")
    out = []
    for root, _d, files in os.walk(folder):
        for f in sorted(files):
            if f.lower().endswith(exts):
                out.append(os.path.join(root, f))
                if len(out) >= limit:
                    return out
    return out


def load_training_images(paths, max_side=768, min_side=64):
    imgs = []
    for p in paths:
        try:
            im = Image.open(p).convert("RGB")
        except Exception:
            continue
        im.thumbnail((max_side, max_side))
        if min(im.size) >= min_side:
            imgs.append(np.asarray(im, dtype=np.uint8))
    return imgs


def _scaled_pool(images, crop):
    """real images at several scales -> different amounts of detail per pixel."""
    pool = []
    for img in images:
        h, w = img.shape[:2]
        for s in (1.0, 0.6, 0.35):
            nh, nw = int(h * s), int(w * s)
            if min(nh, nw) < crop:
                continue
            pool.append(img if s == 1.0 else
                        np.asarray(Image.fromarray(img).resize((nw, nh), Image.BILINEAR)))
    return pool


def _make_batch(real, syn, rng, B, crop):
    out = np.empty((B, crop, crop, 3), dtype=np.uint8)
    for i in range(B):
        src = real if (real and rng.random() < 0.6) else syn
        img = src[int(rng.integers(len(src)))]
        h, w = img.shape[:2]
        y, x = int(rng.integers(0, h - crop + 1)), int(rng.integers(0, w - crop + 1))
        c = img[y:y + crop, x:x + crop]
        if rng.random() < .5:
            c = c[:, ::-1]
        if rng.random() < .5:
            c = c[::-1]
        if rng.random() < .1:
            c = np.repeat(c.mean(axis=2, keepdims=True), 3, axis=2)
        out[i] = c
    t = torch.from_numpy(out).permute(0, 3, 1, 2).float() / 255.0
    contrast = torch.empty(B, 1, 1, 1).uniform_(0.6, 1.2)
    bright = torch.empty(B, 1, 1, 1).uniform_(-0.15, 0.15)
    return ((t - 0.5) * contrast + 0.5 + bright).clamp(0, 1)


def train_model(images, steps=2000, device=None, progress=None, init_model=None,
                batch=8, crop=64, lam_img=80.0, lr=2e-3, seed=0, stop=None):
    """Train Encoder + Decoder together.
    loss = BCE(decoded bits, message bits) + lam_img * MSE(stego, cover)
    The stego image is rounded to 8-bit INSIDE the training loop (straight-through), so the
    Decoder learns on exactly what will be saved to a PNG file."""
    _require_deps()
    device = device or ("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)

    real = _scaled_pool(images, crop)
    syn = [synthetic_image(rng, 128) for _ in range(300)]
    model = init_model or StegoModel()
    model.enc.train()
    model.dec.train()
    model.to(device)
    params = list(model.enc.parameters()) + list(model.dec.parameters())
    opt = torch.optim.Adam(params, lr=lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(steps, 1), eta_min=lr * 0.05)
    bce = nn.BCEWithLogitsLoss()
    hist = {"acc": 0.0, "psnr": 0.0, "loss": 0.0}

    for step in range(1, steps + 1):
        if stop is not None and stop.is_set():
            break
        cover = _make_batch(real, syn, rng, batch, crop).to(device)
        msg = torch.randint(0, 2, (batch, 1, crop, crop), device=device).float()

        stego = model.enc(cover, msg)
        stego_q = stego + (torch.round(stego * 255) / 255 - stego).detach()      # 8-bit rounding
        logits = model.dec(stego_q)

        lam = lam_img * min(1.0, step / (0.3 * steps + 1))                       # warm-up
        mse = torch.mean((stego - cover) ** 2)
        loss = bce(logits, msg) + lam * mse
        opt.zero_grad()
        loss.backward()
        opt.step()
        sched.step()

        if step % 20 == 0 or step == steps:
            with torch.no_grad():
                acc = ((logits > 0).float() == msg).float().mean().item()
                mse_q = torch.mean((stego_q - cover) ** 2).item()
            psnr = 99.0 if mse_q == 0 else 10 * math.log10(1.0 / mse_q)
            hist = {"acc": acc, "psnr": psnr, "loss": loss.item()}
            if progress and (step % 40 == 0 or step == steps):
                progress(f"Training step {step}/{steps}   loss {hist['loss']:.4f}   "
                         f"bit acc {acc * 100:.2f}%   PSNR {psnr:.2f} dB")

    model.to("cpu").eval()
    return model, hist


def evaluate_model(model, images, n=40, crop=128, seed=123):
    """bit accuracy (single pixel, before voting / ECC) and PSNR on random crops."""
    rng = np.random.default_rng(seed)
    pool = [i for i in images if min(i.shape[:2]) >= crop]
    accs, psnrs = [], []
    for _ in range(n):
        img = pool[int(rng.integers(len(pool)))]
        y, x = int(rng.integers(0, img.shape[0] - crop + 1)), int(rng.integers(0, img.shape[1] - crop + 1))
        cover = np.ascontiguousarray(img[y:y + crop, x:x + crop])
        plane = rng.integers(0, 2, (crop, crop)).astype(np.uint8)
        stego = run_encoder(model, cover, plane)
        pred = run_decoder(model, stego).reshape(crop, crop) > 0
        accs.append(float(np.mean(pred == plane.astype(bool))))
        mse = float(np.mean((stego.astype(np.float64) - cover) ** 2))
        psnrs.append(99.0 if mse == 0 else 10 * math.log10(255.0 ** 2 / mse))
    return float(np.mean(accs)), float(np.mean(psnrs))


def train_from_folder(folder, steps, out_path=DEFAULT_WEIGHTS, init_model=None, progress=None, stop=None):
    paths = list_images(folder)
    imgs = load_training_images(paths)
    if len(imgs) < 1:
        raise ValueError("No usable images (at least 64x64 pixels) were found in that folder.")
    if progress:
        progress(f"Loaded {len(imgs)} training images. Training {steps} steps...")
    model, hist = train_model(imgs, steps=steps, progress=progress, init_model=init_model, stop=stop)
    acc, psnr = evaluate_model(model, imgs)
    model.save(out_path, meta={"steps": steps, "images": len(imgs), "acc": acc, "psnr": psnr})
    _MODEL_CACHE[os.path.abspath(out_path)] = model
    return {"images": len(imgs), "acc": acc, "psnr": psnr, "path": out_path}


# ----------------------------------------------------------------------
#  GUI tab  (same look & feel as the other tabs of the toolkit)
# ----------------------------------------------------------------------
class CNNSteganographyTab(ttk.Frame):
    TITLE = "CNN & Autoencoder Steganography (Encoder / Decoder networks)"
    INFO = ("Deep-learning technique - a CNN Encoder hides the message in an almost identical stego image "
            "and a CNN Decoder reads it back. Reed-Solomon + CRC32 (+ optional AES-256-GCM) make the "
            "round trip exact, byte for byte.")

    def __init__(self, parent):
        super().__init__(parent)
        self.mode_var = tk.StringVar(value="encode")
        self.file_path_var = tk.StringVar()
        self.save_path_var = tk.StringVar()
        self.encrypt_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar()
        self.weights_path = DEFAULT_WEIGHTS
        self._jobs = queue.Queue()

        self.create_widgets()
        self.on_mode_change()
        self.refresh_model_status()

    # ---------------- widgets ----------------
    def create_widgets(self):
        tk.Label(self, text=self.TITLE, font=("Arial", 14, "bold"), pady=8).pack()

        mode_frame = tk.LabelFrame(self, text=" 1. Choose Mode and Model ",
                                   font=("Arial", 10, "bold"), padx=10, pady=8)
        mode_frame.pack(fill="x", padx=15, pady=4)
        mode_frame.columnconfigure(3, weight=1)

        tk.Label(mode_frame, text="Mode:", font=("Arial", 10)).grid(row=0, column=0, sticky="w", pady=3)
        tk.Radiobutton(mode_frame, text="Encode (hide message)", variable=self.mode_var,
                       value="encode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=1, sticky="w", padx=10)
        tk.Radiobutton(mode_frame, text="Decode (extract message)", variable=self.mode_var,
                       value="decode", command=self.on_mode_change,
                       font=("Arial", 10)).grid(row=0, column=2, sticky="w", padx=10)

        tk.Label(mode_frame, text="Model:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.model_label = tk.Label(mode_frame, text="", font=("Arial", 9), anchor="w")
        self.model_label.grid(row=1, column=1, columnspan=3, sticky="w", padx=10)

        btns = tk.Frame(mode_frame)
        btns.grid(row=2, column=0, columnspan=4, sticky="w", pady=(4, 0))
        tk.Button(btns, text="📂 Load weights", command=self.load_weights, bg="#0275d8", fg="white",
                  font=("Arial", 9, "bold")).pack(side="left")
        self.train_btn = tk.Button(btns, text="🧠 Train model (folder of images)", command=self.train_model_clicked,
                                   bg="#6f42c1", fg="white", font=("Arial", 9, "bold"))
        self.train_btn.pack(side="left", padx=8)
        tk.Label(btns, text="Steps:", font=("Arial", 9)).pack(side="left")
        self.steps_var = tk.StringVar(value="1500")
        tk.Spinbox(btns, from_=100, to=20000, increment=100, width=7, textvariable=self.steps_var,
                   font=("Arial", 9)).pack(side="left", padx=4)

        tk.Label(mode_frame, text=self.INFO, fg="#555555", font=("Arial", 9), wraplength=600,
                 justify="left").grid(row=3, column=0, columnspan=4, sticky="w", pady=(6, 0))

        file_frame = tk.LabelFrame(self, text=" 2. Choose Files ", font=("Arial", 10, "bold"), padx=10, pady=8)
        file_frame.pack(fill="x", padx=15, pady=4)
        file_frame.columnconfigure(1, weight=1)

        self.file_label = tk.Label(file_frame, text="", font=("Arial", 10))
        self.file_label.grid(row=0, column=0, sticky="w", pady=3)
        tk.Entry(file_frame, textvariable=self.file_path_var, state="readonly",
                 font=("Arial", 10)).grid(row=0, column=1, sticky="ew", padx=8)
        tk.Button(file_frame, text="📁 Browse", command=self.browse_file, bg="#0275d8", fg="white",
                  font=("Arial", 9, "bold")).grid(row=0, column=2)

        self.save_label = tk.Label(file_frame, text="Save stego as:", font=("Arial", 10))
        self.save_label.grid(row=1, column=0, sticky="w", pady=3)
        tk.Entry(file_frame, textvariable=self.save_path_var, state="readonly",
                 font=("Arial", 10)).grid(row=1, column=1, sticky="ew", padx=8)
        self.save_btn = tk.Button(file_frame, text="💾 Save As", command=self.browse_save, bg="#0275d8",
                                  fg="white", font=("Arial", 9, "bold"))
        self.save_btn.grid(row=1, column=2)

        self.tip_label = tk.Label(file_frame, justify="left", wraplength=600, fg="gray", font=("Arial", 8),
                                  text="Tip: the output is always a lossless PNG. Never convert it to JPEG. "
                                       "Decode with the SAME weights file that was used to encode.")
        self.tip_label.grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        msg_frame = tk.LabelFrame(self, text=" 3. Message ", font=("Arial", 10, "bold"), padx=10, pady=8)
        msg_frame.pack(fill="x", padx=15, pady=4)
        self.message_label = tk.Label(msg_frame, text="Type the message to hide:", font=("Arial", 10))
        self.message_label.pack(anchor="w")
        self.message_text = tk.Text(msg_frame, height=4, font=("Arial", 11))
        self.message_text.pack(fill="x", pady=4)

        enc_frame = tk.LabelFrame(self, text=" 4. Optional Encryption Layer (Bonus) ",
                                  font=("Arial", 10, "bold"), padx=10, pady=8)
        enc_frame.pack(fill="x", padx=15, pady=4)
        tk.Checkbutton(enc_frame, text="Encrypt the message before embedding (AES-256-GCM)",
                       variable=self.encrypt_var, command=self.on_encrypt_toggle,
                       font=("Arial", 10)).grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(enc_frame, text="Password:", font=("Arial", 10)).grid(row=1, column=0, sticky="w", pady=3)
        self.password_entry = tk.Entry(enc_frame, textvariable=self.password_var, show="*",
                                       font=("Arial", 10), width=30, state="disabled")
        self.password_entry.grid(row=1, column=1, sticky="w", padx=8)

        btn_frame = tk.Frame(self)
        btn_frame.pack(fill="x", padx=15, pady=6)
        self.run_btn = tk.Button(btn_frame, text="", command=self.run_action, bg="#5cb85c", fg="white",
                                 font=("Arial", 11, "bold"), pady=5)
        self.run_btn.pack(side="left", fill="x", expand=True)

        report_frame = tk.LabelFrame(self, text=" Result ", font=("Arial", 10, "bold"), padx=10, pady=6)
        report_frame.pack(fill="both", expand=True, padx=15, pady=(4, 10))
        self.report_text = tk.Text(report_frame, height=9, font=("Consolas", 10), bg="#f7f7f9", state="disabled")
        self.report_text.pack(fill="both", expand=True)

    # ---------------- small helpers ----------------
    def on_encrypt_toggle(self):
        self.password_entry.config(state="normal" if self.encrypt_var.get() else "disabled")

    def on_mode_change(self):
        encode = self.mode_var.get() == "encode"
        self.file_label.config(text="Cover image:" if encode else "Stego image:")
        self.message_label.config(text="Type the message to hide:" if encode else "Extracted message:")
        self.run_btn.config(text="🔒 Encode (Hide Message)" if encode else "🔍 Decode (Extract Message)",
                            bg="#5cb85c" if encode else "#f0ad4e")
        self.save_btn.config(state="normal" if encode else "disabled")
        self.save_label.config(fg="black" if encode else "gray")
        self._set_message("")
        self._set_report("")

    def refresh_model_status(self):
        if not TORCH_OK:
            self.model_label.config(text="PyTorch not installed  ->  pip install torch", fg="red")
        elif not RS_OK:
            self.model_label.config(text="reedsolo not installed  ->  pip install reedsolo", fg="red")
        elif os.path.isfile(self.weights_path):
            self.model_label.config(text=f"Ready: {os.path.basename(self.weights_path)}", fg="green")
        else:
            self.model_label.config(text="No trained model yet - press 'Train model' (or 'Load weights')",
                                    fg="#c9302c")

    def _model(self):
        return get_model(self.weights_path)

    def load_weights(self):
        path = filedialog.askopenfilename(title="Select a weights file",
                                          filetypes=[("PyTorch weights", "*.pt *.pth"), ("All Files", "*.*")])
        if not path:
            return
        try:
            get_model(path, reload=True)
        except Exception as e:
            messagebox.showerror("Error", f"Could not load the weights:\n{e}")
            return
        self.weights_path = path
        self.refresh_model_status()

    def browse_file(self):
        path = filedialog.askopenfilename(title="Select an image",
                                          filetypes=[("Images", "*.png *.bmp *.jpg *.jpeg"), ("All Files", "*.*")])
        if not path:
            return
        self.file_path_var.set(path)
        if self.mode_var.get() == "encode":
            base, _ = os.path.splitext(path)
            self.save_path_var.set(f"{base}_cnn_stego.png")
            try:
                w, h = Image.open(path).size
                self.tip_label.config(
                    text=f"Image {w}x{h}: capacity up to {max_message_bytes(h, w)} bytes "
                         f"(~{max_message_bytes(h, w) // 3} bytes for a safe 3x repetition). "
                         f"The output is a lossless PNG - never convert it to JPEG.")
            except Exception:
                pass

    def browse_save(self):
        path = filedialog.asksaveasfilename(title="Save the stego image", defaultextension=".png",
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

    # ---------------- background jobs (keep the window responsive) ----------------
    def _start_job(self, work, on_done):
        self._jobs = queue.Queue()
        self.run_btn.config(state="disabled")
        self.train_btn.config(state="disabled")

        def target():
            try:
                self._jobs.put(("done", work(lambda t: self._jobs.put(("progress", t)))))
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
                    self.train_btn.config(state="normal")
                    on_done(kind, value)
                    return
        except queue.Empty:
            pass
        self.after(100, lambda: self._poll_job(on_done))

    # ---------------- actions ----------------
    def run_action(self):
        if self.mode_var.get() == "encode":
            self.do_encode()
        else:
            self.do_decode()

    def do_encode(self):
        cover_path = self.file_path_var.get()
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
        try:
            model = self._model()
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        self._set_report("Working... (running in the background)")
        original = message.encode("utf-8")

        def work(progress):
            return cnn_encode(cover_path, original, out_path, password, model, progress)

        def done(kind, value):
            if kind == "error":
                self._set_report("")
                messagebox.showerror("Error", f"An error occurred while hiding the message:\n{value}")
                return
            self._set_report(self.format_report(value, out_path))
            if value["verified"]:
                messagebox.showinfo("Success", f"Message hidden and verified.\nSaved at:\n{out_path}")
            else:
                messagebox.showwarning(
                    "Warning", "The file was saved, but the round-trip check failed:\n" + value["why"] +
                    "\n\nTry a shorter message, a larger / less noisy cover image, or train the model longer.")

        self._start_job(work, done)

    def do_decode(self):
        stego_path = self.file_path_var.get()
        if not stego_path or not os.path.isfile(stego_path):
            messagebox.showwarning("Warning", "Please choose a stego image first!")
            return
        password = self._get_password()
        if password is False:
            return
        try:
            model = self._model()
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        self._set_report("Working... (running in the background)")

        def work(progress):
            return cnn_decode(stego_path, password, model, progress)

        def done(kind, value):
            if kind == "error":
                self._set_message("")
                self._set_report("[No hidden message found using this model]")
                messagebox.showwarning("Search Result", str(value))
                return
            text = value.decode("utf-8", errors="replace")
            self._set_message(text)
            self._set_report(f"Technique : CNN Autoencoder\nExtracted : {len(value)} bytes")
            messagebox.showinfo("Extraction Complete", "The hidden message was extracted successfully!")

        self._start_job(work, done)

    def train_model_clicked(self):
        if not TORCH_OK or not RS_OK:
            messagebox.showerror("Error", "PyTorch and reedsolo are required:\n  pip install torch reedsolo")
            return
        try:
            steps = int(self.steps_var.get())
            if steps < 50:
                raise ValueError
        except ValueError:
            messagebox.showwarning("Warning", "Steps must be a whole number (at least 50).")
            return
        folder = filedialog.askdirectory(title="Select a folder with training images (PNG / JPG)")
        if not folder:
            return

        init = None
        if os.path.isfile(self.weights_path):
            if messagebox.askyesno("Continue training?",
                                   "A trained model already exists.\n\nYes = fine-tune it\nNo = start from scratch\n\n"
                                   "(Images hidden with the old weights can NOT be decoded with the new ones.)"):
                try:
                    init = StegoModel.load(self.weights_path)
                except Exception:
                    init = None
        out_path = self.weights_path

        self._set_report("Preparing training...")

        def work(progress):
            return train_from_folder(folder, steps, out_path, init, progress)

        def done(kind, value):
            if kind == "error":
                self._set_report("")
                messagebox.showerror("Error", f"Training failed:\n{value}")
                return
            self.refresh_model_status()
            self._set_report(f"Training finished.\nImages used     : {value['images']}\n"
                             f"Pixel bit acc   : {value['acc'] * 100:.2f}%  (before voting and ECC)\n"
                             f"PSNR            : {value['psnr']:.2f} dB\nSaved to        : {value['path']}")
            messagebox.showinfo("Training finished", "The model was trained and saved.")

        self._start_job(work, done)

    def format_report(self, r, out_path):
        psnr = "inf" if r["psnr"] == float("inf") else f"{r['psnr']:.2f} dB"
        verdict = ("YES - recovered message matches the original, byte for byte" if r["verified"]
                   else "NO - the recovered message does NOT match!  " + r["why"])
        return (f"Technique        : CNN Autoencoder (Encoder/Decoder){' + AES-256-GCM' if r['encrypted'] else ''}\n"
                f"Image            : {r['size'][0]}x{r['size'][1]} RGB  |  max message {r['capacity']} bytes\n"
                f"Message          : {r['message_bytes']} bytes -> {r['coded_bytes']} bytes after CRC + Reed-Solomon\n"
                f"Repetition       : each coded bit is stored {r['repeat']:.1f}x (soft-voting)\n"
                f"Bit accuracy     : {r['pixel_acc'] * 100:.2f}% per pixel -> {r['vote_acc'] * 100:.2f}% after voting "
                f"(RS fixed {r['rs_corrected']} bytes)\n"
                f"Pixels changed   : {r['changed']} of {r['pixels']}  |  max |difference| {r['max_diff']}\n"
                f"MSE / PSNR       : {r['mse']:.4f} / {psnr}\n"
                f"Round-trip OK    : {verdict}\n"
                f"Saved to         : {out_path}")


# ----------------------------------------------------------------------
#  Command line:  python cnn_stego.py train <image_folder> [steps]
# ----------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == "train":
        n_steps = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
        res = train_from_folder(sys.argv[2], n_steps, progress=print)
        print(res)
    else:
        print(__doc__)
