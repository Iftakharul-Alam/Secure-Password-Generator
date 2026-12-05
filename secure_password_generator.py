"""Secure Password Generator: offline Tkinter application, Python 3.10+."""
from __future__ import annotations

import math
import secrets
import string
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = set("O0Il1|`")
MAX_BULK = 100


def generate_password(length: int, upper: bool = True, lower: bool = True,
                      digits: bool = True, symbols: bool = True,
                      exclude_ambiguous: bool = False) -> tuple[str, float]:
    """Return a secure password and conservative entropy estimate.

    Each enabled character class is guaranteed at least one character.
    A rejection-sampling approach avoids biased shuffling or modulo mapping.
    """
    groups = []
    for enabled, chars in ((upper, string.ascii_uppercase),
                           (lower, string.ascii_lowercase),
                           (digits, string.digits), (symbols, SYMBOLS)):
        if enabled:
            filtered = ''.join(c for c in chars if not exclude_ambiguous or c not in AMBIGUOUS)
            if filtered:
                groups.append(filtered)
    if not groups:
        raise ValueError("Select at least one character group.")
    if not isinstance(length, int) or not 8 <= length <= 128:
        raise ValueError("Password length must be between 8 and 128.")
    if length < len(groups):
        raise ValueError("Password length is too short for the selected groups.")

    alphabet = ''.join(groups)
    # Uniformly sample strings until all requested classes are represented.
    # At lengths >= 8 this finishes quickly for the available groups.
    while True:
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            break
    # Conservative: conditioned distribution over accepted strings has no more
    # than length * log2(alphabet size) bits of entropy.
    estimate = length * math.log2(len(alphabet))
    return password, estimate


def strength_label(bits: float) -> str:
    if bits < 40:
        return "Weak"
    if bits < 60:
        return "Moderate"
    if bits < 80:
        return "Strong"
    return "Very Strong"


class PasswordGeneratorApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Secure Password Generator")
        self.geometry("790x690")
        self.minsize(640, 560)
        self.configure(bg="#f3f6fb")
        self.length = tk.IntVar(value=20)
        self.upper = tk.BooleanVar(value=True)
        self.lower = tk.BooleanVar(value=True)
        self.digits = tk.BooleanVar(value=True)
        self.symbols = tk.BooleanVar(value=True)
        self.exclude = tk.BooleanVar(value=False)
        self.count = tk.IntVar(value=1)
        self.show = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="Ready. Passwords are generated locally.")
        self.entropy = tk.StringVar(value="")
        self.history: list[str] = []
        self._build()
        self._update_entropy()

    def _build(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TFrame", background="#f3f6fb")
        style.configure("TLabel", background="#f3f6fb", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=7)
        style.configure("TCheckbutton", background="#f3f6fb", font=("Segoe UI", 10))
        root = ttk.Frame(self, padding=22)
        root.pack(fill="both", expand=True)
        ttk.Label(root, text="Secure Password Generator", font=("Segoe UI", 21, "bold")).pack(anchor="w")
        ttk.Label(root, text="Offline • Cryptographically secure • No automatic password storage").pack(anchor="w", pady=(0, 17))

        settings = ttk.LabelFrame(root, text="Generation settings", padding=12)
        settings.pack(fill="x")
        line = ttk.Frame(settings)
        line.pack(fill="x", pady=4)
        ttk.Label(line, text="Password length (8–128):").pack(side="left")
        length_box = ttk.Spinbox(line, from_=8, to=128, textvariable=self.length, width=8)
        length_box.pack(side="left", padx=10)
        ttk.Label(line, text="Passwords to generate (1–100):").pack(side="left", padx=(12, 0))
        ttk.Spinbox(line, from_=1, to=MAX_BULK, textvariable=self.count, width=7).pack(side="left", padx=10)
        opts = ttk.Frame(settings)
        opts.pack(fill="x", pady=8)
        for index, (label, var) in enumerate((("Uppercase A–Z", self.upper),
                                               ("Lowercase a–z", self.lower),
                                               ("Digits 0–9", self.digits),
                                               ("Symbols", self.symbols),
                                               ("Exclude ambiguous characters", self.exclude))):
            ttk.Checkbutton(opts, text=label, variable=var, command=self._update_entropy).grid(
                row=index // 2, column=index % 2, sticky="w", padx=(0, 26), pady=4)
        ttk.Label(settings, textvariable=self.entropy).pack(anchor="w", pady=(4, 0))

        buttons = ttk.Frame(root)
        buttons.pack(fill="x", pady=13)
        ttk.Button(buttons, text="Generate Passwords", command=self.generate).pack(side="left")
        ttk.Button(buttons, text="Copy Selected", command=self.copy_selected).pack(side="left", padx=7)
        ttk.Button(buttons, text="Export to TXT", command=self.export).pack(side="left")
        ttk.Button(buttons, text="Clear History", command=self.clear).pack(side="right")

        output = ttk.LabelFrame(root, text="Generated passwords (session only)", padding=10)
        output.pack(fill="both", expand=True)
        area = ttk.Frame(output)
        area.pack(fill="both", expand=True)
        self.listbox = tk.Listbox(area, font=("Consolas", 11), selectmode=tk.EXTENDED,
                                  activestyle="none", exportselection=False)
        scrollbar = ttk.Scrollbar(area, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scrollbar.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        ttk.Label(root, text="Security: clipboard contents may be accessible to other applications. Clear your clipboard after use.",
                  wraplength=720).pack(anchor="w", pady=(12, 3))
        ttk.Label(root, textvariable=self.status, wraplength=720).pack(anchor="w")
        for var in (self.length, self.upper, self.lower, self.digits, self.symbols, self.exclude):
            var.trace_add("write", lambda *_: self._update_entropy())

    def _options(self) -> dict:
        try:
            length = self.length.get()
        except (tk.TclError, ValueError) as exc:
            raise ValueError("Enter a valid integer password length.") from exc
        return dict(length=length, upper=self.upper.get(), lower=self.lower.get(),
                    digits=self.digits.get(), symbols=self.symbols.get(),
                    exclude_ambiguous=self.exclude.get())

    def _update_entropy(self) -> None:
        try:
            options = self._options()
            groups = [chars for enabled, chars in ((options["upper"], string.ascii_uppercase),
                     (options["lower"], string.ascii_lowercase),
                     (options["digits"], string.digits), (options["symbols"], SYMBOLS)) if enabled]
            size = sum(len([c for c in g if not options["exclude_ambiguous"] or c not in AMBIGUOUS]) for g in groups)
            if size == 0 or not 8 <= options["length"] <= 128:
                self.entropy.set("Select a character group and a length between 8 and 128.")
            else:
                bits = options["length"] * math.log2(size)
                self.entropy.set(f"Estimated entropy upper bound: {bits:.1f} bits • {strength_label(bits)}")
        except (ValueError, tk.TclError):
            self.entropy.set("Enter valid settings.")

    def generate(self) -> None:
        try:
            options = self._options()
            count = self.count.get()
            if not 1 <= count <= MAX_BULK:
                raise ValueError("Bulk count must be between 1 and 100.")
            passwords = [generate_password(**options)[0] for _ in range(count)]
        except (ValueError, tk.TclError) as exc:
            messagebox.showerror("Invalid settings", str(exc))
            return
        self.history.extend(passwords)
        for pwd in passwords:
            self.listbox.insert(tk.END, pwd)
        self.listbox.see(tk.END)
        self.status.set(f"Generated {count} password(s). {len(self.history)} in session history.")

    def copy_selected(self) -> None:
        indices = self.listbox.curselection()
        if not indices:
            messagebox.showinfo("Nothing selected", "Select one or more passwords first.")
            return
        value = '\n'.join(self.listbox.get(i) for i in indices)
        try:
            self.clipboard_clear()
            self.clipboard_append(value)
            self.update()  # Retain clipboard after window closes on supported systems.
            self.status.set(f"Copied {len(indices)} password(s) to clipboard.")
        except tk.TclError as exc:
            messagebox.showerror("Clipboard error", str(exc))

    def export(self) -> None:
        if not self.history:
            messagebox.showinfo("Nothing to export", "Generate passwords first.")
            return
        if not messagebox.askyesno("Security warning", "This saves passwords as PLAIN TEXT. Anyone with file access may read them. Continue?"):
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt")],
                                            initialfile="generated_passwords.txt")
        if not path:
            return
        dest = Path(path)
        if dest.exists() and not messagebox.askyesno("Overwrite?", "This file already exists. Replace it?"):
            return
        try:
            # Exclusive creation avoids accidental overwrite between dialog and write.
            if dest.exists():
                dest.write_text('\n'.join(self.history) + '\n', encoding='utf-8')
            else:
                with dest.open('x', encoding='utf-8') as handle:
                    handle.write('\n'.join(self.history) + '\n')
            try:
                dest.chmod(0o600)
            except OSError:
                pass
            self.status.set(f"Exported {len(self.history)} passwords to {dest.name}.")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def clear(self) -> None:
        self.history.clear()
        self.listbox.delete(0, tk.END)
        self.status.set("Session history cleared. Clipboard contents are unchanged.")


if __name__ == "__main__":
    PasswordGeneratorApp().mainloop()
