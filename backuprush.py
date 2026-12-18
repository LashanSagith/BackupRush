"""
BackupRush - encrypted incremental backup (prototype)
Install:  pip install cryptography
Run:      python backuprush.py
Build exe: pip install pyinstaller && pyinstaller --onefile --windowed backuprush.py

- 1st backup: every file. Next backups: only new/modified files.
- Every file is encrypted (AES-256-GCM, chunked) with a key derived from your
  password (scrypt). Tampering with a backup file is detected on restore.
- Without the password, the backup cannot be read. DON'T LOSE THE PASSWORD.
"""
import os, json, queue, threading, tkinter as tk
from hashlib import sha256
from tkinter import filedialog, messagebox, ttk
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

CHUNK = 4 * 1024 * 1024
META = ".backuprush"
BLUE1, BLUE2, BLUE3 = (0, 120, 255), (0, 200, 255), (20, 60, 200)


def derive_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def blob_name(rel):
    return sha256(rel.encode()).hexdigest() + ".brx"


def enc_small(key, data, aad):
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, data, aad)


def dec_small(key, data, aad):
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


def encrypt_file(key, src, dst, name):
    aes, tmp = AESGCM(key), dst + ".tmp"
    with open(src, "rb") as f, open(tmp, "wb") as o:
        i = 0
        while True:
            chunk = f.read(CHUNK)
            if not chunk and i > 0:
                break
            n = os.urandom(12)
            ct = aes.encrypt(n, chunk, f"{name}:{i}".encode())
            o.write(n + len(ct).to_bytes(4, "big") + ct)
            i += 1
            if not chunk:
                break
            yield len(chunk)
    os.replace(tmp, dst)


def decrypt_file(key, src, dst, name):
    aes = AESGCM(key)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(src, "rb") as f, open(dst, "wb") as o:
        i = 0
        while True:
            n = f.read(12)
            if not n:
                break
            ln = int.from_bytes(f.read(4), "big")
            o.write(aes.decrypt(n, f.read(ln), f"{name}:{i}".encode()))
            i += 1


def load_vault(dest, password):
    meta = os.path.join(dest, META)
    os.makedirs(meta, exist_ok=True)
    sp, mp = os.path.join(meta, "salt"), os.path.join(meta, "manifest.enc")
    if os.path.exists(sp):
        salt = open(sp, "rb").read()
    else:
        salt = os.urandom(16)
        open(sp, "wb").write(salt)
    key = derive_key(password, salt)
    manifest = {}
    if os.path.exists(mp):
        try:
            manifest = json.loads(dec_small(key, open(mp, "rb").read(), b"manifest"))
        except Exception:
            raise ValueError("Wrong password or damaged backup.")
    return key, manifest, mp


def save_manifest(key, manifest, mp):
    data = enc_small(key, json.dumps(manifest).encode(), b"manifest")
    open(mp + ".tmp", "wb").write(data)
    os.replace(mp + ".tmp", mp)


def run_backup(src, dest, password, report):
    key, manifest, mp = load_vault(dest, password)
    dest_abs = os.path.abspath(dest)
    todo, total = [], 0
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) != dest_abs]
        for fn in files:
            p = os.path.join(root, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            rel = os.path.relpath(p, src).replace("\\", "/")
            old = manifest.get(rel)
            if not old or old["size"] != st.st_size or old["mtime"] != int(st.st_mtime):
                todo.append((p, rel, st))
                total += st.st_size
    if not todo:
        report(100, "Everything is already backed up.")
        return
    done, failed = 0, 0
    for idx, (p, rel, st) in enumerate(todo, 1):
        name = blob_name(rel)
        try:
            for n in encrypt_file(key, p, os.path.join(dest, META, name), name):
                done += n
                report(done * 100 / max(total, 1), f"{idx}/{len(todo)}  {rel[-60:]}")
            manifest[rel] = {"size": st.st_size, "mtime": int(st.st_mtime), "blob": name}
        except OSError:
            failed += 1  # locked/unreadable file - skip, try again next run
        if idx % 50 == 0:
            save_manifest(key, manifest, mp)
    save_manifest(key, manifest, mp)
    report(100, f"Done. {len(todo) - failed} file(s) backed up" + (f", {failed} skipped." if failed else "."))


def run_restore(dest, out, password, report):
    key, manifest, _ = load_vault(dest, password)
    items = list(manifest.items())
    for i, (rel, m) in enumerate(items, 1):
        decrypt_file(key, os.path.join(dest, META, m["blob"]), os.path.join(out, rel), m["blob"])
        report(i * 100 / len(items), rel[-60:])
    report(100, f"Restored {len(items)} file(s).")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("BackupRush")
        self.geometry("520x680")
        self.resizable(False, False)
        self.configure(bg="white")
        self.q, self.busy = queue.Queue(), False
        self.src, self.dst, self.pw = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.header()
        self.ring = tk.Canvas(self, width=280, height=280, bg="white", highlightthickness=0)
        self.ring.pack(pady=(18, 6))
        self.status = tk.Label(self, text="Ready", bg="white", fg="#456", font=("Segoe UI", 10))
        self.status.pack()
        self.draw(0)
        form = tk.Frame(self, bg="white")
        form.pack(pady=10, padx=30, fill="x")
        self.row(form, "Source folder", self.src, 0, lambda: self.pick(self.src))
        self.row(form, "External drive / backup folder", self.dst, 1, lambda: self.pick(self.dst))
        tk.Label(form, text="Password", bg="white", fg="#123", font=("Segoe UI", 9, "bold")).grid(row=4, column=0, sticky="w", pady=(8, 0))
        tk.Entry(form, textvariable=self.pw, show="•", relief="solid", bd=1).grid(row=5, column=0, columnspan=2, sticky="ew", ipady=4)
        form.columnconfigure(0, weight=1)
        bf = tk.Frame(self, bg="white")
        bf.pack(pady=12)
        self.b1 = self.button(bf, "Backup Now", self.start_backup)
        self.b2 = self.button(bf, "Restore", self.start_restore)
        self.after(100, self.poll)

    def header(self):
        c = tk.Canvas(self, width=520, height=90, highlightthickness=0)
        c.pack()
        for x in range(520):
            t = x / 520
            col = "#%02x%02x%02x" % tuple(int(BLUE3[i] + (BLUE2[i] - BLUE3[i]) * t) for i in range(3))
            c.create_line(x, 0, x, 90, fill=col)
        c.create_text(260, 38, text="BackupRush", fill="white", font=("Segoe UI", 26, "bold"))
        c.create_text(260, 68, text="Fast. Incremental. Encrypted.", fill="#dff3ff", font=("Segoe UI", 10))

    def row(self, f, label, var, r, cmd):
        tk.Label(f, text=label, bg="white", fg="#123", font=("Segoe UI", 9, "bold")).grid(row=r * 2, column=0, sticky="w", pady=(8, 0))
        tk.Entry(f, textvariable=var, relief="solid", bd=1).grid(row=r * 2 + 1, column=0, sticky="ew", ipady=4)
        tk.Button(f, text="Browse", command=cmd, relief="flat", bg="#e8f2ff", fg="#0a54c8").grid(row=r * 2 + 1, column=1, padx=(6, 0))

    def button(self, parent, text, cmd):
        c = tk.Canvas(parent, width=170, height=46, highlightthickness=0, cursor="hand2", bg="white")
        for x in range(170):
            t = x / 170
            col = "#%02x%02x%02x" % tuple(int(BLUE1[i] + (BLUE2[i] - BLUE1[i]) * t) for i in range(3))
            c.create_line(x, 0, x, 46, fill=col)
        c.create_text(85, 23, text=text, fill="white", font=("Segoe UI", 12, "bold"))
        c.bind("<Button-1>", lambda e: cmd())
        c.pack(side="left", padx=8)
        return c

    def pick(self, var):
        d = filedialog.askdirectory()
        if d:
            var.set(d)

    def draw(self, pct):
        c = self.ring
        c.delete("all")
        c.create_oval(20, 20, 260, 260, outline="#e6eefb", width=22)
        if pct > 0:
            c.create_arc(20, 20, 260, 260, start=90, extent=-min(pct, 99.999) * 3.6 if pct < 100 else -359.99,
                         style="arc", outline="#0a78ff", width=22)
        c.create_text(140, 140, text=f"{int(pct)}%", fill="#0a54c8", font=("Segoe UI", 44, "bold"))

    def report(self, pct, msg):
        self.q.put((pct, msg))

    def poll(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "end":
                    self.busy = False
                    if item[1]:
                        messagebox.showerror("BackupRush", item[1])
                else:
                    self.draw(item[0])
                    self.status.config(text=item[1])
        except queue.Empty:
            pass
        self.after(60, self.poll)

    def launch(self, fn, *args):
        if self.busy:
            return

        def work():
            err = ""
            try:
                fn(*args, self.report)
            except Exception as e:
                err = str(e)
            self.q.put(("end", err))
        self.busy = True
        self.draw(0)
        threading.Thread(target=work, daemon=True).start()

    def check(self, need_src):
        if (need_src and not os.path.isdir(self.src.get())) or not os.path.isdir(self.dst.get()) or len(self.pw.get()) < 8:
            messagebox.showwarning("BackupRush", "Choose the folders and a password (min 8 characters).")
            return False
        return True

    def start_backup(self):
        if self.check(True):
            self.launch(run_backup, self.src.get(), self.dst.get(), self.pw.get())

    def start_restore(self):
        if self.check(False):
            out = filedialog.askdirectory(title="Restore into...")
            if out:
                self.launch(run_restore, self.dst.get(), out, self.pw.get())


if __name__ == "__main__":
    App().mainloop()
