import base64
import json
import math
import os
import re
import string
import sys
import time
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import messagebox, ttk

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DB_FILE = "users_db.json"
KEY_FILE = "aes256.key"
DEFAULT_USERS = ["Stepanov_1", "Stepanov_2", "Stepanov_3", "Stepanov_4", "Stepanov_5"]

#######################################
# Параметри політики паролів
#######################################
PASSWORD_HISTORY_SIZE = 3          # скільки старих паролів зберігається
DEFAULT_PASSWORD_MAX_AGE_DAYS = 30  # термін дії пароля по дефолту
MAX_FAILED_ATTEMPTS = 3            # невдалих спроб до блокування користувача
USER_LOCK_SECONDS = 5 * 60         # тривалість блокування користувача
SYSTEM_MAX_FAILED_ATTEMPTS = 5     # невдалих спроб (будь які логіни) до блокування форми входу
SYSTEM_LOCK_SECONDS = 60           # тривалість блокування форми входу
MIN_KEY_INTERVAL = 1.0            # сек, інтервал між натисканнями, швидший за який — "нелюдський". Для тесту = 1с
MIN_AVG_KEY_INTERVAL = 0.5        # сек, мінімальний середній інтервал між натисканнями. Для тесту = 0,5с
MAX_FAST_INTERVALS_RATIO = 0.3     # допустимий % "занадто швидких" інтервалів


def _now() -> datetime:
    return datetime.now()


#######################################
# Шифрування паролів (AES-256-GCM)
#######################################
def load_or_create_key() -> bytes:
    """Завантажуємо 256-бітний ключ AES з файлу або генеруємо новий."""
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise ValueError("Файл ключа пошкоджено: очікується 32 байти (AES-256)")
        return key
    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass
    return key


def encrypt_password(username: str, password: str) -> str:
    """Шифруємо пароль алгоритмом AES-256-GCM.
    Ім'я користувача використовується як associated data, тому шифротекст
    неможливо перенести на інший обліковий запис.
    Результат: base64(nonce(12 байт) + шифротекст + тег).
    """
    aes = AESGCM(load_or_create_key())
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, password.encode("utf-8"), username.encode("utf-8"))
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_password(username: str, token: str) -> str:
    aes = AESGCM(load_or_create_key())
    raw = base64.b64decode(token)
    nonce, ct = raw[:12], raw[12:]
    return aes.decrypt(nonce, ct, username.encode("utf-8")).decode("utf-8")


def check_password(username: str, user_rec: dict, password: str) -> bool:
    try:
        return decrypt_password(username, user_rec["password_enc"]) == password
    except (InvalidTag, KeyError, ValueError):
        return False


###################################
# Історія паролів та термін дії
##################################
def is_password_reused(username: str, user_rec: dict, password: str) -> bool:
    """True, якщо пароль збігається з поточним або одним із 3 останніх старих."""
    tokens = []
    if user_rec.get("password_enc"):
        tokens.append(user_rec["password_enc"])
    tokens.extend(user_rec.get("password_history", []))
    for token in tokens:
        try:
            if decrypt_password(username, token) == password:
                return True
        except (InvalidTag, ValueError):
            continue
    return False


def parse_max_age(value) -> int:
    """Перетворює введений термін дії пароля на кількість днів.
    Порожнє значення/None -> 30 днів (за замовчуванням)."""
    if value is None or str(value).strip() == "":
        return DEFAULT_PASSWORD_MAX_AGE_DAYS
    days = int(str(value).strip())
    if days <= 0:
        raise ValueError("Термін дії пароля має бути додатним числом днів")
    return days


def set_user_password(db: dict, username: str, new_password: str,
                      max_age_days=None, now: datetime | None = None,
                      check_history: bool = True) -> tuple[bool, str]:
    """Встановлює новий пароль: перевіряє історію, переносить поточний пароль
    в історію (не більше 3 записів), шифрує новий та оновлює дату зміни."""
    now = now or _now()
    user_rec = db[username]

    if check_history and is_password_reused(username, user_rec, new_password):
        return False, (f"Пароль збігається з поточним або одним із "
                       f"{PASSWORD_HISTORY_SIZE} попередніх. Вмикаємо уяву, потрібен інший пароль.")

    if user_rec.get("password_enc"):
        history = [user_rec["password_enc"]] + user_rec.get("password_history", [])
        user_rec["password_history"] = history[:PASSWORD_HISTORY_SIZE]
    else:
        user_rec.setdefault("password_history", [])

    user_rec["password_enc"] = encrypt_password(username, new_password)
    user_rec["password_changed_at"] = now.isoformat(timespec="seconds")
    if max_age_days is not None or "password_max_age_days" not in user_rec:
        user_rec["password_max_age_days"] = parse_max_age(max_age_days)
    return True, ""


def password_expires_at(user_rec: dict) -> datetime:
    changed = datetime.fromisoformat(user_rec["password_changed_at"])
    days = user_rec.get("password_max_age_days", DEFAULT_PASSWORD_MAX_AGE_DAYS)
    return changed + timedelta(days=days)


def is_password_expired(user_rec: dict, now: datetime | None = None) -> bool:
    return (now or _now()) >= password_expires_at(user_rec)


def password_days_left(user_rec: dict, now: datetime | None = None) -> int:
    delta = password_expires_at(user_rec) - (now or _now())
    return max(0, delta.days)


###################################
# Блокування при невдалих спробах
#################################
def user_lock_remaining(user_rec: dict, now: datetime | None = None) -> int:
    """Скільки секунд ще діє блокування користувача (0 — не заблокований)."""
    locked_until = user_rec.get("locked_until")
    if not locked_until:
        return 0
    remaining = (datetime.fromisoformat(locked_until) - (now or _now())).total_seconds()
    if remaining <= 0:
        user_rec["locked_until"] = None
        user_rec["failed_attempts"] = 0
        return 0
    return math.ceil(remaining)


def register_failed_attempt(user_rec: dict, now: datetime | None = None) -> str:
    now = now or _now()
    user_rec["failed_attempts"] = user_rec.get("failed_attempts", 0) + 1
    left = MAX_FAILED_ATTEMPTS - user_rec["failed_attempts"]
    if left <= 0:
        user_rec["locked_until"] = (now + timedelta(seconds=USER_LOCK_SECONDS)).isoformat(timespec="seconds")
        return (f"Перевищено кількість спроб ({MAX_FAILED_ATTEMPTS}). "
                f"Ботяра, відпочинь {USER_LOCK_SECONDS // 60} хв.")
    return f"Залишилось спроб: {left}"


def reset_failed_attempts(user_rec: dict):
    user_rec["failed_attempts"] = 0
    user_rec["locked_until"] = None


class LoginGuard:
    """Блокування всієї форми входу (системи) при серії невдалих спроб,
    незалежно від того, які логіни підбираються."""

    def __init__(self):
        self.failures = 0
        self.locked_until = 0.0

    def remaining(self, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        if self.locked_until and now >= self.locked_until:
            self.locked_until = 0.0
            self.failures = 0
        return max(0, math.ceil(self.locked_until - now)) if self.locked_until else 0

    def fail(self, now: float | None = None) -> bool:
        """Реєструє невдалу спробу. Повертає True, якщо систему заблоковано."""
        now = time.monotonic() if now is None else now
        self.failures += 1
        if self.failures >= SYSTEM_MAX_FAILED_ATTEMPTS:
            self.locked_until = now + SYSTEM_LOCK_SECONDS
            return True
        return False

    def success(self):
        self.failures = 0


#########################################################################
# Захист від вставки та автоматичного/занадто швидкого введення
###########################################################################
def check_typing_behaviour(timestamps: list[float], value_len: int) -> tuple[bool, str]:
    """Аналізує, чи був пароль введений людиною посимвольно.
    timestamps - моменти натискання друкованих клавіш у полі пароля.
    """
    if value_len == 0:
        return True, ""
    if value_len > len(timestamps):
        return False, "вставка/автозаповнення заборонена"
    if len(timestamps) < 2:
        return True, ""
    intervals = [b - a for a, b in zip(timestamps, timestamps[1:])]
    fast = sum(1 for i in intervals if i < MIN_KEY_INTERVAL)
    avg = sum(intervals) / len(intervals)
    if avg < MIN_AVG_KEY_INTERVAL or fast / len(intervals) > MAX_FAST_INTERVALS_RATIO:
        return False, (f"Пароль введено занадто швидко (середній інтервал {avg * 1000:.0f} мс). "
                       "Підозра на автоматичне введення.")
    return True, ""


class SecurePasswordEntry(ttk.Entry):
    """Поле пароля, яке забороняє вставку (Ctrl/Cmd+V, Shift+Insert, середня кнопка
    миші, контекстне меню) та фіксує час кожного натискання клавіші."""

    PASTE_SEQUENCES = ("<<Paste>>", "<<PasteSelection>>", "<Control-v>", "<Control-V>",
                       "<Command-v>", "<Command-V>", "<Shift-Insert>", "<Button-2>", "<Button-3>",
                       "<<Copy>>", "<<Cut>>")

    def __init__(self, master, on_paste_blocked=None, **kwargs):
        kwargs.setdefault("show", "*")
        super().__init__(master, **kwargs)
        self.on_paste_blocked = on_paste_blocked
        self.paste_attempts = 0
        self.key_times: list[float] = []
        for seq in self.PASTE_SEQUENCES:
            try:
                self.bind(seq, self._block_paste)
            except tk.TclError:
                pass  # послідовність не підтримується на цій платформі
        self.bind("<KeyPress>", self._on_key, add="+")

    def _block_paste(self, _event=None):
        self.paste_attempts += 1
        if self.on_paste_blocked:
            self.on_paste_blocked()
        return "break"

    def _on_key(self, event):
        if event.char and len(event.char) == 1 and event.char.isprintable():
            self.key_times.append(time.monotonic())

    def typing_check(self) -> tuple[bool, str]:
        return check_typing_behaviour(self.key_times, len(self.get()))

    def reset(self):
        self.delete(0, tk.END)
        self.key_times.clear()


###################
# Автентифікація
####################
def authenticate(db: dict, username: str, password: str,
                 now: datetime | None = None) -> tuple[str, str]:
    """Повертає (status, message), status: ok | expired | locked | bad_password | no_user."""
    now = now or _now()
    if username not in db:
        return "no_user", "Невірне ім'я користувача або пароль"
    user_rec = db[username]

    remaining = user_lock_remaining(user_rec, now)
    if remaining:
        return "locked", f"Обліковий запис заблоковано. Спробуйте через {remaining} с."

    if not check_password(username, user_rec, password):
        msg = register_failed_attempt(user_rec, now)
        status = "locked" if user_rec.get("locked_until") else "bad_password"
        return status, f"Невірне ім'я користувача або пароль.\n{msg}"

    reset_failed_attempts(user_rec)
    if is_password_expired(user_rec, now):
        return "expired", "Термін дії пароля сплив. Необхідно встановити новий пароль."
    return "ok", ""


#############
# База даних
###############
def init_db():
    """Створення та ініціалізація бази даних JSON з 5 користувачами.
    Stepanov_1 робимо адміністратором (is_admin = True), решта — звичайні користувачі.
    """
    if not os.path.exists(DB_FILE):
        db_data = {}
        for i, username in enumerate(DEFAULT_USERS):
            db_data[username] = {
                "is_complex": True,
                "is_admin": (i == 0)  # адмін - перший користувач з DEFAULT_USERS
            }
            set_user_password(db_data, username, username, check_history=False)
            reset_failed_attempts(db_data[username])
        save_db(db_data)


def migrate_user(username: str, user_rec: dict) -> bool:
    """Переводить записи старого формату (пароль у відкритому вигляді) у новий."""
    changed = False
    if "password" in user_rec:
        plain = user_rec.pop("password")
        user_rec["password_enc"] = encrypt_password(username, plain)
        changed = True
    defaults = {
        "password_history": [],
        "password_changed_at": _now().isoformat(timespec="seconds"),
        "password_max_age_days": DEFAULT_PASSWORD_MAX_AGE_DAYS,
        "failed_attempts": 0,
        "locked_until": None,
    }
    for key, value in defaults.items():
        if key not in user_rec:
            user_rec[key] = value
            changed = True
    return changed


def load_db() -> dict:
    init_db()
    try:
        with open(DB_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        messagebox.showerror("Error", f"Не вдалося завантажити БД: {e}")
        return {}
    if any([migrate_user(u, rec) for u, rec in data.items()]):
        save_db(data)
    return data


def save_db(data: dict):
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)


def validate_password(password: str, is_complex: bool) -> tuple[bool, str]:
    if not password:
        return False, "Пароль не може бути порожнім"
    if is_complex:
        if len(password) < 8:
            return False, "Складний пароль повинен містити не менше 8 символів."

        sets_count = 0
        if re.search(r"[a-z]", password):
            sets_count += 1
        if re.search(r"[A-Z]", password):
            sets_count += 1
        if re.search(r"\d", password):
            sets_count += 1
        if re.search(f"[{re.escape(string.punctuation)}]", password):
            sets_count += 1

        if sets_count < 3:
            return False, (
                "Складний пароль повинен містити символи мінімум з 3-х наборів:\n"
                "1) Малі літери (a-z)\n"
                "2) Великі літери (A-Z)\n"
                "3) Цифри (0-9)\n"
                "4) Спецсимволи (!@#$%^&*...)"
            )
    return True, ""


######################
# Графічний інтерфейс
#########################
class App(tk.Tk):
    def __init__(self):
        super().__init__()

        # Заголовок головного вікна
        self.title("AdmKS_Stepanov")
        self.geometry("480x420")
        self.resizable(False, False)

        self.configure(bg="#ececec")
        self.update_idletasks()

        self.current_user = None
        self.db = load_db()
        self.guard = LoginGuard()

        self.create_menu()
        self.build_auth_ui()

    # Про автора
    def create_menu(self):
        menubar = tk.Menu(self)
        self.config(menu=menubar)

        author_menu = tk.Menu(menubar, tearoff=0)
        author_menu.add_command(label="Про автора", command=self.show_author_info)
        menubar.add_cascade(label="Інформація", menu=author_menu)

    def show_author_info(self):
        messagebox.showinfo("Про автора", "KSDM-51, Mykola Stepanov")

    # Перемикання інтерфейсів
    def clear_frame(self):
        for widget in self.winfo_children():
            if not isinstance(widget, (tk.Menu, tk.Toplevel)):
                widget.destroy()

    def make_password_entry(self, parent, status_label: ttk.Label) -> SecurePasswordEntry:
        def warn():
            status_label.config(text="Вставка пароля заборонена. Вводимо руцями.",
                                foreground="red")
        return SecurePasswordEntry(parent, on_paste_blocked=warn, width=35)

    # інтерфейс автентифікації користувача
    def build_auth_ui(self):
        self.clear_frame()
        self.current_user = None

        frame = ttk.Frame(self, padding="20")
        frame.pack(expand=True, fill="both")

        ttk.Label(frame, text="Автентифікація", font=("Arial", 14, "bold")).pack(pady=10)

        ttk.Label(frame, text="Ім'я користувача:").pack(anchor="w", pady=(5, 0))
        username_entry = ttk.Entry(frame, width=35)
        username_entry.pack(pady=5)

        ttk.Label(frame, text="Пароль:").pack(anchor="w", pady=(5, 0))
        status = ttk.Label(frame, text="", foreground="red", wraplength=420, justify="center")
        password_entry = self.make_password_entry(frame, status)
        password_entry.pack(pady=5)

        login_btn = ttk.Button(frame, text="Залогінитись")
        login_btn.pack(pady=15)
        status.pack()

        def countdown():
            if not login_btn.winfo_exists():
                return
            remaining = self.guard.remaining()
            if remaining:
                login_btn.state(["disabled"])
                status.config(text=f"Система заблокована через підбір паролів. "
                                   f"Залишилось {remaining} с.", foreground="red")
                self.after(1000, countdown)
            else:
                login_btn.state(["!disabled"])
                status.config(text="")

        def system_fail():
            if self.guard.fail():
                countdown()

        def login():
            if self.guard.remaining():
                countdown()
                return

            user = username_entry.get().strip()
            pwd = password_entry.get()

            ok, msg = password_entry.typing_check()
            if not ok:
                password_entry.reset()
                extra = ""
                if user in self.db and not user_lock_remaining(self.db[user]):
                    extra = "\n" + register_failed_attempt(self.db[user])
                    save_db(self.db)
                system_fail()
                messagebox.showerror("Error", msg + extra)
                return

            result, msg = authenticate(self.db, user, pwd)
            save_db(self.db)
            password_entry.reset()

            if result in ("ok", "expired"):
                self.guard.success()
                self.current_user = user
                if result == "expired":
                    messagebox.showwarning("Пароль прострочено", msg)
                    self.open_change_password_dialog(forced=True)
                else:
                    self.build_dashboard_ui()
                return

            system_fail()
            messagebox.showerror("Error", msg)

        login_btn.config(command=login)
        countdown()

    # Панель управління після успішного входу
    def build_dashboard_ui(self):
        self.clear_frame()

        frame = ttk.Frame(self, padding="20")
        frame.pack(expand=True, fill="both")

        user_rec = self.db[self.current_user]
        is_admin = user_rec.get("is_admin", False)

        ttk.Label(
            frame,
            text=f"Bardzo zdrawije, челяднику!",
            font=("Arial", 12, "bold"),
            foreground="green",
            justify="center"
        ).pack(pady=10)

        expires = password_expires_at(user_rec).strftime("%d.%m.%Y %H:%M")
        ttk.Label(
            frame,
            text=f"Пароль дійсний до {expires} (залишилось днів: {password_days_left(user_rec)})",
        ).pack(pady=(0, 10))

        # Кнопки, доступні тільки адміністраторам
        if is_admin:
            ttk.Button(
                frame,
                text="Додати нового користувача",
                command=self.open_add_user_dialog,
                width=30
            ).pack(pady=5)
            ttk.Button(
                frame,
                text="Розблокувати користувача",
                command=self.open_unlock_dialog,
                width=30
            ).pack(pady=5)

        ttk.Button(
            frame,
            text="Змінити пароль",
            command=self.open_change_password_dialog,
            width=30
        ).pack(pady=5)

        ttk.Button(
            frame,
            text="Вийти з акаунту",
            command=self.build_auth_ui,
            width=30
        ).pack(pady=15)

    # Додати нового користувача з можливістю вказати права
    def open_add_user_dialog(self):
        if not self.db[self.current_user].get("is_admin", False):
            messagebox.showerror("Error", "Цю дію може виконувати лише адміністратор")
            return

        dialog = tk.Toplevel(self)
        dialog.title("Додати користувача")
        dialog.geometry("400x400")
        dialog.grab_set()

        ttk.Label(dialog, text="Логін").pack(anchor="w", padx=20, pady=(15, 0))
        user_entry = ttk.Entry(dialog, width=30)
        user_entry.pack(padx=20, pady=5)

        ttk.Label(dialog, text="Пароль").pack(anchor="w", padx=20, pady=(5, 0))
        status = ttk.Label(dialog, text="", foreground="red", wraplength=360)
        pwd_entry = self.make_password_entry(dialog, status)
        pwd_entry.pack(padx=20, pady=5)

        ttk.Label(dialog, text=f"Термін дії пароля, днів (порожньо — {DEFAULT_PASSWORD_MAX_AGE_DAYS})").pack(
            anchor="w", padx=20, pady=(5, 0))
        age_entry = ttk.Entry(dialog, width=30)
        age_entry.pack(padx=20, pady=5)

        is_complex_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            dialog,
            text="Необхідний складний пароль",
            variable=is_complex_var
        ).pack(anchor="w", padx=20, pady=5)

        is_admin_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            dialog,
            text="Адміністратор",
            variable=is_admin_var
        ).pack(anchor="w", padx=20, pady=5)

        def save_user():
            new_user = user_entry.get().strip()
            new_pwd = pwd_entry.get()
            is_complex = is_complex_var.get()
            is_admin = is_admin_var.get()

            if not new_user:
                messagebox.showerror("Error", "Ім'я користувача не може бути порожнім", parent=dialog)
                return

            if new_user in self.db:
                messagebox.showerror("Error", "Користувач з таким іменем вже існує", parent=dialog)
                return

            ok, msg = pwd_entry.typing_check()
            if not ok:
                pwd_entry.reset()
                messagebox.showerror("Error", msg, parent=dialog)
                return

            valid, msg = validate_password(new_pwd, is_complex)
            if not valid:
                messagebox.showerror("Error", f"Помилка перевірки пароля: {msg}", parent=dialog)
                return

            try:
                max_age = parse_max_age(age_entry.get())
            except ValueError:
                messagebox.showerror("Error", "Термін дії має бути цілим додатним числом днів", parent=dialog)
                return

            self.db[new_user] = {"is_complex": is_complex, "is_admin": is_admin}
            set_user_password(self.db, new_user, new_pwd, max_age_days=max_age, check_history=False)
            reset_failed_attempts(self.db[new_user])
            save_db(self.db)
            messagebox.showinfo("Info", f"Користувач {new_user} доданий "
                                        f"(термін дії пароля: {max_age} дн.)", parent=dialog)
            dialog.destroy()

        ttk.Button(dialog, text="Створити", command=save_user).pack(pady=10)
        status.pack()

    # Розблокування користувача адміністратором
    def open_unlock_dialog(self):
        locked = [u for u, rec in self.db.items() if user_lock_remaining(rec)]
        if not locked:
            messagebox.showinfo("Info", "Заблокованих користувачів немає")
            return

        dialog = tk.Toplevel(self)
        dialog.title("Розблокування")
        dialog.geometry("320x160")
        dialog.grab_set()

        ttk.Label(dialog, text="Заблоковані користувачі:").pack(anchor="w", padx=20, pady=(15, 0))
        select = ttk.Combobox(dialog, values=locked, state="readonly", width=28)
        select.set(locked[0])
        select.pack(padx=20, pady=5)

        def unlock():
            reset_failed_attempts(self.db[select.get()])
            save_db(self.db)
            messagebox.showinfo("Info", f"Користувача {select.get()} розблоковано", parent=dialog)
            dialog.destroy()

        ttk.Button(dialog, text="Розблокувати", command=unlock).pack(pady=15)

    # Зміна пароля (forced=True — примусова зміна простроченого пароля при вході)
    def open_change_password_dialog(self, forced: bool = False):
        is_admin = self.db[self.current_user].get("is_admin", False) and not forced

        dialog = tk.Toplevel(self)
        dialog.title("Зміна пароля")
        dialog.geometry("400x340")
        dialog.grab_set()

        if forced:
            ttk.Label(dialog, text="Термін дії вашого пароля сплив.\nВстановіть новий пароль.",
                      foreground="red").pack(padx=20, pady=(15, 0))

            def cancel_forced():
                dialog.destroy()
                self.build_auth_ui()
            dialog.protocol("WM_DELETE_WINDOW", cancel_forced)

        if is_admin:
            ttk.Label(dialog, text="Оберіть користувача:").pack(anchor="w", padx=20, pady=(15, 0))
            user_select = ttk.Combobox(dialog, values=list(self.db.keys()), state="readonly", width=28)
            user_select.set(self.current_user)
            user_select.pack(padx=20, pady=5)
        else:
            ttk.Label(dialog, text=f"Користувач: {self.current_user}", font=("Arial", 11, "bold")).pack(
                anchor="w", padx=20, pady=(15, 0))

        ttk.Label(dialog, text="Новий пароль:").pack(anchor="w", padx=20, pady=(5, 0))
        status = ttk.Label(dialog, text="", foreground="red", wraplength=360)
        pwd_entry = self.make_password_entry(dialog, status)
        pwd_entry.pack(padx=20, pady=5)

        age_entry = None
        if is_admin:
            ttk.Label(dialog, text=f"Термін дії пароля, днів (порожньо — {DEFAULT_PASSWORD_MAX_AGE_DAYS})").pack(
                anchor="w", padx=20, pady=(5, 0))
            age_entry = ttk.Entry(dialog, width=30)
            age_entry.pack(padx=20, pady=5)

        def apply_change():
            target_user = user_select.get() if is_admin else self.current_user
            new_pwd = pwd_entry.get()

            ok, msg = pwd_entry.typing_check()
            if not ok:
                pwd_entry.reset()
                messagebox.showerror("Error", msg, parent=dialog)
                return

            target_is_complex = self.db[target_user].get("is_complex", False)
            valid, msg = validate_password(new_pwd, target_is_complex)
            if not valid:
                messagebox.showerror("Error", msg, parent=dialog)
                return

            max_age = None
            if age_entry is not None:
                try:
                    max_age = parse_max_age(age_entry.get())
                except ValueError:
                    messagebox.showerror("Error", "Термін дії має бути цілим додатним числом днів", parent=dialog)
                    return

            ok, msg = set_user_password(self.db, target_user, new_pwd, max_age_days=max_age)
            if not ok:
                pwd_entry.reset()
                messagebox.showerror("Error", msg, parent=dialog)
                return
            save_db(self.db)

            messagebox.showinfo("Info", f"Пароль для {target_user} змінено", parent=dialog)
            dialog.destroy()
            if forced:
                self.build_dashboard_ui()

        ttk.Button(dialog, text="Зберегти", command=apply_change).pack(pady=10)
        status.pack()


if __name__ == "__main__":
    if "--demo" in sys.argv:
        run_demo()
    else:
        app = App()
        app.mainloop()
