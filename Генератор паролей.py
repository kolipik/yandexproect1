"""
Генератор криптостойких паролей и пассфраз
Разработан в рамках проекта "Анализ стойкости паролей среди учащихся"
Автор: Казунин Сергей, 9Д класс, МБОУ СОШ №24 г. Хабаровск
Версия 1.0
"""
import secrets
import string
import json
import hashlib
import math
from typing import List, Dict
from datetime import datetime
from PyQt6.QtWidgets import *
from PyQt6.QtCore import Qt
import sys


class PasswordGenerator:
    """
    Класс генератора паролей.
    Содержит три основных способа создания безопасных паролей:
    1) Случайный пароль на основе криптографического генератора
    2) Пассфраза из нескольких слов
    3) Алгоритмический пароль, зависящий от мастер-ключа и сервиса
    """

    def __init__(self):
        """Инициализация алфавитов и загрузка словаря слов."""
        self.lowercase = string.ascii_lowercase
        self.uppercase = string.ascii_uppercase
        self.digits = string.digits
        self.symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"

        # Загружаем словарный список для генерации пассфраз
        self.wordlist = self._load_wordlist("wordlist_ru.txt")

        # Набор часто используемых и слабых паролей для проверки
        self.common_passwords = [
            '123456', 'password', '12345678', 'qwerty', '123456789',
            '12345', '1234', '111111', '1234567', 'dragon',
            '123123', 'baseball', 'abc123', 'football', 'monkey',
            'letmein', 'shadow', 'master', '666666', 'qwertyuiop',
            '123321', 'mustang', '1234567890', 'michael', '654321',
            'superman', '1qaz2wsx', '7777777', '121212', '000000',
            'qazwsx', '123qwe', 'killer', 'trustno1', 'jordan'
        ]

    def _load_wordlist(self, filename: str) -> List[str]:
        """
        Загрузка словаря для пассфраз.
        Если файла нет — используется резервный список.
        """
        try:
            with open(filename, "r", encoding="utf-8") as f:
                return [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            return [
                "кошка","собака","дом","школа","ученик","река","лес","море",
                "цветок","работа","игра","урок","семья","город","улица"
            ]

    def generate_random_password(self, length=12,
                                 use_lowercase=True,
                                 use_uppercase=True,
                                 use_digits=True,
                                 use_symbols=True):
        """
        Генерация полностью случайного пароля.
        Используется криптографически стойкий генератор secrets.
        """
        if length < 8:
            raise ValueError("Длина пароля должна быть не менее 8 символов")

        # Формируем алфавит из выбранных типов символов
        alphabet = ""
        if use_lowercase: alphabet += self.lowercase
        if use_uppercase: alphabet += self.uppercase
        if use_digits: alphabet += self.digits
        if use_symbols: alphabet += self.symbols

        if not alphabet:
            raise ValueError("Должен быть выбран хотя бы один тип символов")

        # Создаём пароль посимвольно
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        return password

    def generate_passphrase(self, num_words=4,
                            separator="-",
                            capitalize=True,
                            add_number=True,
                            add_symbol=False):
        """
        Генерация пассфразы — длинного, но легко запоминаемого пароля
        из нескольких случайных слов.
        """

        if num_words < 3:
            raise ValueError("Количество слов должно быть не менее 3")

        # Выбираем случайные слова из словаря
        words = [secrets.choice(self.wordlist) for _ in range(num_words)]

        # Первая буква слов — заглавная
        if capitalize:
            words = [w.capitalize() for w in words]

        # Добавление случайного числа
        if add_number:
            words.append(str(secrets.randbelow(1000)))

        # Добавление случайного символа
        if add_symbol:
            words.append(secrets.choice(self.symbols))

        return separator.join(words)

    def generate_algorithmic_password(self, master_key, service, length=12, version=1):
        """
        Алгоритмический пароль (детерминированный):
        один и тот же мастер-ключ + сервис всегда дадут одинаковый пароль.
        """
        # Создаём "соль" из названия сервиса
        salt = f"{service.lower()}_{version}".encode("utf-8")

        # Хешируем комбинацию мастер-ключа и соли
        data = master_key.encode("utf-8") + salt
        h = hashlib.sha256(data).hexdigest()

        # Превращаем хеш в пароль
        alphabet = self.lowercase + self.uppercase + self.digits + self.symbols
        password = []
        for i in range(length):
            part = h[i * 2:(i + 1) * 2]
            idx = int(part, 16) % len(alphabet)
            password.append(alphabet[idx])
        return "".join(password)

    def estimate_entropy(self, password: str) -> float:
        """
        Оценка криптостойкости пароля через энтропию.
        Чем больше результат — тем сложнее подбор.
        """
        charset = 0
        if any(c in self.lowercase for c in password): charset += 26
        if any(c in self.uppercase for c in password): charset += 26
        if any(c in self.digits for c in password): charset += 10
        if any(c in self.symbols for c in password): charset += len(self.symbols)

        # Если определить алфавит не удалось
        if charset == 0:
            charset = 94

        return round(len(password) * math.log2(charset), 2)


class GUI(QWidget):
    """
    Основной графический интерфейс программы.
    Реализован на PyQt6 и содержит 4 вкладки:
    1) Генерация случайного пароля
    2) Генерация пассфразы
    3) Алгоритмический пароль
    4) Проверка стойкости
    """

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Генератор паролей PyQt6")
        self.setMinimumWidth(750)

        self.generator = PasswordGenerator()
        self.history = []  # История сгенерированных паролей

        # Основной вертикальный контейнер
        layout = QVBoxLayout(self)

        # Заголовок программы
        title = QLabel("ГЕНЕРАТОР ПАРОЛЕЙ")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size:22px;font-weight:bold;")
        layout.addWidget(title)

        # Панель вкладок
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.create_random_tab()
        self.create_pass_tab()
        self.create_alg_tab()
        self.create_check_tab()

        # Поле вывода сгенерированного пароля
        self.output = QLineEdit()
        self.output.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.output.setStyleSheet("font-size:18px;")
        layout.addWidget(self.output)

        # Кнопки копирования и сохранения
        buttons = QHBoxLayout()

        copy = QPushButton("📋 Копировать")
        copy.clicked.connect(self.copy_pwd)
        buttons.addWidget(copy)

        save = QPushButton("💾 Сохранить JSON")
        save.clicked.connect(self.save)
        buttons.addWidget(save)

        layout.addLayout(buttons)

    # ---------- ВКЛАДКА 1: СЛУЧАЙНЫЙ ПАРОЛЬ ----------
    def create_random_tab(self):
        """Вкладка генерации случайного безопасного пароля"""
        tab = QWidget()
        box = QVBoxLayout(tab)

        self.len = QSpinBox()
        self.len.setRange(8, 40)
        self.len.setValue(12)
        box.addWidget(QLabel("Длина пароля:"))
        box.addWidget(self.len)

        # Флаги выбора типов символов
        self.low = QCheckBox("Строчные")
        self.up = QCheckBox("Заглавные")
        self.dg = QCheckBox("Цифры")
        self.sm = QCheckBox("Символы")
        for x in (self.low, self.up, self.dg, self.sm):
            x.setChecked(True)
            box.addWidget(x)

        btn = QPushButton("Сгенерировать пароль")
        btn.clicked.connect(self.run_random)
        box.addWidget(btn)

        self.tabs.addTab(tab, "Случайный пароль")

    # ---------- ВКЛАДКА 2: ПАССФРАЗА ----------
    def create_pass_tab(self):
        """Вкладка генерации пассфразы из слов"""
        tab = QWidget()
        box = QVBoxLayout(tab)

        box.addWidget(QLabel("Количество слов:"))
        self.words = QComboBox()
        self.words.addItems(["3", "4", "5", "6"])
        self.words.setCurrentText("4")
        box.addWidget(self.words)

        self.sep = QLineEdit("-")
        box.addWidget(QLabel("Разделитель:"))
        box.addWidget(self.sep)

        self.cap = QCheckBox("С заглавной буквы")
        self.cap.setChecked(True)
        box.addWidget(self.cap)

        self.num = QCheckBox("Добавить число")
        self.num.setChecked(True)
        box.addWidget(self.num)

        self.sym = QCheckBox("Добавить символ")
        box.addWidget(self.sym)

        btn = QPushButton("Сгенерировать пассфразу")
        btn.clicked.connect(self.run_phrase)
        box.addWidget(btn)

        self.tabs.addTab(tab, "Пассфраза")

    # ---------- ВКЛАДКА 3: АЛГОРИТМИЧЕСКИЙ ПАРОЛЬ ----------
    def create_alg_tab(self):
        """Вкладка детерминированного (алгоритмического) пароля"""
        tab = QWidget()
        box = QVBoxLayout(tab)

        self.master = QLineEdit()
        self.master.setPlaceholderText("Мастер пароль")
        box.addWidget(self.master)

        self.service = QLineEdit()
        self.service.setPlaceholderText("Сервис")
        box.addWidget(self.service)

        self.alg_len = QSpinBox()
        self.alg_len.setRange(8, 40)
        self.alg_len.setValue(12)
        box.addWidget(self.alg_len)

        btn = QPushButton("Сгенерировать пароль")
        btn.clicked.connect(self.run_alg)
        box.addWidget(btn)

        self.tabs.addTab(tab, "Алгоритмический")

    # ---------- ВКЛАДКА 4: ПРОВЕРКА СТОЙКОСТИ ----------
    def create_check_tab(self):
        """Вкладка анализа и оценки сложности пароля"""
        tab = QWidget()
        box = QVBoxLayout(tab)

        self.check = QLineEdit()
        self.check.setPlaceholderText("Введите пароль")
        box.addWidget(self.check)

        b = QPushButton("Проверить")
        b.clicked.connect(self.run_check)
        box.addWidget(b)

        # Заголовок результата
        self.strength_label = QLabel("Сложность не проверялась")
        self.strength_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.strength_label.setStyleSheet("font-size:18px;font-weight:bold;padding:8px;")
        box.addWidget(self.strength_label)

        # Текстовый отчёт
        self.result = QTextEdit()
        box.addWidget(self.result)

        self.tabs.addTab(tab, "Проверка стойкости")

    # ---------- ОБЩИЕ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ----------
    def show_pwd(self, pwd):
        """Отображение пароля и добавление его в историю"""
        self.output.setText(pwd)
        self.history.append({
            "password": pwd,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        })

    def run_random(self):
        """Запуск генерации случайного пароля"""
        pwd = self.generator.generate_random_password(
            self.len.value(),
            self.low.isChecked(),
            self.up.isChecked(),
            self.dg.isChecked(),
            self.sm.isChecked()
        )
        self.show_pwd(pwd)

    def run_phrase(self):
        """Запуск генерации пассфразы"""
        pwd = self.generator.generate_passphrase(
            int(self.words.currentText()),
            self.sep.text(),
            self.cap.isChecked(),
            self.num.isChecked(),
            self.sym.isChecked()
        )
        self.show_pwd(pwd)

    def run_alg(self):
        """Запуск алгоритмического пароля"""
        pwd = self.generator.generate_algorithmic_password(
            self.master.text(),
            self.service.text(),
            self.alg_len.value()
        )
        self.show_pwd(pwd)

    def run_check(self):
        """Проверка и оценка сложности введённого пароля"""
        p = self.check.text()

        has_lower = any(c.islower() for c in p)
        has_upper = any(c.isupper() for c in p)
        has_digit = any(c.isdigit() for c in p)
        has_symbol = any(c in self.generator.symbols for c in p)

        ent = self.generator.estimate_entropy(p)

        report = []
        report.append(f"Пароль: {p}")
        report.append(f"Длина: {len(p)} символов")
        report.append(f"Энтропия: {ent} бит\n")

        report.append("Проверка состава символов:")
        report.append(f"• Строчные буквы: {'Да' if has_lower else 'Нет'}")
        report.append(f"• Заглавные буквы: {'Да' if has_upper else 'Нет'}")
        report.append(f"• Цифры: {'Да' if has_digit else 'Нет'}")
        report.append(f"• Спецсимволы: {'Да' if has_symbol else 'Нет'}\n")

        types_count = sum([has_lower, has_upper, has_digit, has_symbol])

        if len(p) < 10:
            report.append("⚠ Рекомендация: увеличьте длину пароля (минимум 12 символов).")
        if types_count < 3:
            report.append("⚠ Рекомендация: используйте больше разных типов символов.")
        if p.lower() in self.generator.common_passwords:
            report.append("❌ Этот пароль находится в списке самых слабых!")

        self.result.setText("\n".join(report))

        if ent < 30 or types_count <= 1:
            text = "Очень слабый пароль"
            color = "red"
        elif ent < 50 or types_count == 2:
            text = "Слабый пароль"
            color = "orangered"
        elif ent < 70:
            text = "Средний пароль"
            color = "orange"
        elif ent < 90:
            text = "Сильный пароль"
            color = "green"
        else:
            text = "Очень сильный пароль"
            color = "limegreen"

        self.strength_label.setText(text)
        self.strength_label.setStyleSheet(
            f"font-size:18px;font-weight:bold;padding:8px;background:{color};color:black;"
        )

    def copy_pwd(self):
        """Копирование пароля в буфер обмена"""
        QApplication.clipboard().setText(self.output.text())

    def save(self):
        """Сохранение истории паролей в JSON файл"""
        if not self.history:
            return

        path, _ = QFileDialog.getSaveFileName(self, "Сохранить", "passwords.json")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.history, f, ensure_ascii=False, indent=2)
            QMessageBox.information(self, "OK", "Сохранено")


def main():
    """Запуск приложения PyQt6"""
    app = QApplication(sys.argv)
    w = GUI()
    w.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()