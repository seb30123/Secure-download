import sys
import threading
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QTableWidget, QTableWidgetItem, QHeaderView,
    QStackedWidget, QFrame, QFileDialog, QMessageBox, QSplitter,
    QTextEdit, QProgressBar,
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt6.QtGui import QColor, QFont, QPalette

from api_client import OrchestratorClient

DARK_BG = "#0f1117"
CARD_BG = "#161b22"
BORDER = "#30363d"
ACCENT = "#58a6ff"
GREEN = "#3fb950"
ORANGE = "#ff8c00"
RED = "#ff4444"
TEXT = "#e1e4e8"
MUTED = "#8b949e"


class WorkerSignals(QObject):
    updated = pyqtSignal(list)
    report_ready = pyqtSignal(dict)


class SecureDownloadApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.client = OrchestratorClient()
        self.signals = WorkerSignals()
        self.signals.updated.connect(self.refresh_table)
        self.signals.report_ready.connect(self.show_report_panel)
        self._setup_ui()
        self._start_polling()

    # ─── UI ────────────────────────────────────────────────────────────────────

    def _setup_ui(self):
        self.setWindowTitle("SecureDownload")
        self.setMinimumSize(900, 600)

        self._apply_dark_theme()

        root = QWidget()
        root.setStyleSheet(f"background:{DARK_BG};")
        self.setCentralWidget(root)

        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Panneau gauche : liste des scans
        left = QWidget()
        left.setFixedWidth(380)
        left.setStyleSheet(f"background:{CARD_BG}; border-right: 1px solid {BORDER};")
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(0)

        header = QLabel("  🛡 SecureDownload")
        header.setFixedHeight(50)
        header.setStyleSheet(f"""
            background: {DARK_BG};
            color: {TEXT};
            font-size: 15px;
            font-weight: bold;
            border-bottom: 1px solid {BORDER};
            padding-left: 10px;
        """)
        left_layout.addWidget(header)

        self.status_label = QLabel("  Orchestrateur : ...")
        self.status_label.setFixedHeight(28)
        self.status_label.setStyleSheet(f"color:{MUTED}; font-size:11px; padding-left:10px; background:{CARD_BG};")
        left_layout.addWidget(self.status_label)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Fichier", "Statut", "Actions"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(1, 95)
        self.table.setColumnWidth(2, 90)
        self.table.verticalHeader().setVisible(False)
        self.table.setStyleSheet(f"""
            QTableWidget {{
                background: {CARD_BG};
                color: {TEXT};
                border: none;
                gridline-color: {BORDER};
                font-size: 12px;
            }}
            QHeaderView::section {{
                background: {DARK_BG};
                color: {MUTED};
                border: none;
                border-bottom: 1px solid {BORDER};
                padding: 6px;
                font-size: 11px;
            }}
            QTableWidget::item:selected {{ background: #1f2937; }}
        """)
        self.table.cellClicked.connect(self._on_row_clicked)
        left_layout.addWidget(self.table)

        refresh_btn = QPushButton("↻  Rafraîchir")
        refresh_btn.setFixedHeight(36)
        refresh_btn.setStyleSheet(f"""
            QPushButton {{
                background: {DARK_BG};
                color: {ACCENT};
                border: none;
                border-top: 1px solid {BORDER};
                font-size: 12px;
            }}
            QPushButton:hover {{ background: #1f2937; }}
        """)
        refresh_btn.clicked.connect(self._fetch_instances)
        left_layout.addWidget(refresh_btn)

        main_layout.addWidget(left)

        # Panneau droit : rapport
        self.right_stack = QStackedWidget()
        self.right_stack.setStyleSheet(f"background:{DARK_BG};")

        # Page vide
        empty = QLabel("← Sélectionnez un scan pour voir le rapport")
        empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty.setStyleSheet(f"color:{MUTED}; font-size:13px;")
        self.right_stack.addWidget(empty)

        # Page rapport
        self.report_widget = ReportWidget(self.client)
        self.right_stack.addWidget(self.report_widget)

        main_layout.addWidget(self.right_stack)

    def _apply_dark_theme(self):
        palette = QPalette()
        palette.setColor(QPalette.ColorRole.Window, QColor(DARK_BG))
        palette.setColor(QPalette.ColorRole.WindowText, QColor(TEXT))
        palette.setColor(QPalette.ColorRole.Base, QColor(CARD_BG))
        palette.setColor(QPalette.ColorRole.Text, QColor(TEXT))
        self.setPalette(palette)

    # ─── Polling ────────────────────────────────────────────────────────────────

    def _start_polling(self):
        self._fetch_instances()
        self.timer = QTimer()
        self.timer.timeout.connect(self._fetch_instances)
        self.timer.start(4000)

    def _fetch_instances(self):
        def worker():
            ok = self.client.health()
            instances = self.client.list_instances()
            # Enrichir avec statuts
            enriched = []
            for inst in instances:
                status = self.client.get_status(inst["download_id"])
                enriched.append({**inst, **status})
            self.signals.updated.emit(enriched)

            label = f"  Orchestrateur : {'✅ Connecté' if ok else '❌ Hors ligne'}"
            self.status_label.setText(label)

        threading.Thread(target=worker, daemon=True).start()

    def refresh_table(self, instances: list):
        self.table.setRowCount(len(instances))
        self._instances = instances

        status_colors = {
            "done": GREEN, "scanning": ACCENT,
            "downloading": ORANGE, "error": RED, "created": MUTED,
        }
        status_icons = {
            "done": "✅", "scanning": "🔍",
            "downloading": "⬇", "error": "❌", "created": "⏳",
        }

        for row, inst in enumerate(instances):
            did = inst["download_id"]
            fname = QTableWidgetItem(did[:8] + "…")
            fname.setForeground(QColor(ACCENT))
            self.table.setItem(row, 0, fname)

            status = inst.get("status", "unknown")
            icon = status_icons.get(status, "?")
            color = status_colors.get(status, MUTED)
            s_item = QTableWidgetItem(f"{icon} {status}")
            s_item.setForeground(QColor(color))
            self.table.setItem(row, 1, s_item)

            view_btn = QPushButton("Rapport")
            view_btn.setStyleSheet(f"background:{ACCENT}; color:#000; border-radius:4px; font-size:11px; padding:3px 6px;")
            view_btn.clicked.connect(lambda _, d=did: self._load_report(d))
            self.table.setCellWidget(row, 2, view_btn)

        self.table.setRowHeight(row if instances else 0, 38)
        for r in range(len(instances)):
            self.table.setRowHeight(r, 38)

    def _on_row_clicked(self, row, col):
        if col != 2 and self._instances:
            did = self._instances[row]["download_id"]
            self._load_report(did)

    def _load_report(self, download_id: str):
        def worker():
            data = self.client.get_report(download_id)
            self.signals.report_ready.emit({"download_id": download_id, "data": data})
        threading.Thread(target=worker, daemon=True).start()

    def show_report_panel(self, payload: dict):
        self.report_widget.load(payload["download_id"], payload["data"])
        self.right_stack.setCurrentWidget(self.report_widget)


class ReportWidget(QWidget):
    def __init__(self, client: OrchestratorClient):
        super().__init__()
        self.client = client
        self.current_id = None
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Verdict
        self.verdict_label = QLabel("—")
        self.verdict_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.verdict_label.setFixedHeight(80)
        self.verdict_label.setStyleSheet(f"font-size:28px; font-weight:bold; border-radius:8px; color:{TEXT};")
        layout.addWidget(self.verdict_label)

        # Score bar
        self.score_bar = QProgressBar()
        self.score_bar.setFixedHeight(10)
        self.score_bar.setStyleSheet(f"""
            QProgressBar {{ border-radius:5px; background:{BORDER}; text-align:center; }}
            QProgressBar::chunk {{ border-radius:5px; }}
        """)
        layout.addWidget(self.score_bar)

        self.score_label = QLabel("")
        self.score_label.setStyleSheet(f"font-size:11px; color:{MUTED};")
        layout.addWidget(self.score_label)

        # Rapport brut
        self.report_text = QTextEdit()
        self.report_text.setReadOnly(True)
        self.report_text.setStyleSheet(f"""
            QTextEdit {{
                background:{CARD_BG};
                color:{TEXT};
                border: 1px solid {BORDER};
                border-radius:6px;
                font-family: monospace;
                font-size: 11px;
                padding: 10px;
            }}
        """)
        layout.addWidget(self.report_text)

        # Boutons action
        btn_row = QHBoxLayout()
        self.btn_extract = QPushButton("⬇  Télécharger sur ma machine")
        self.btn_extract.setFixedHeight(38)
        self.btn_extract.setStyleSheet(f"background:#238636; color:#fff; border-radius:6px; font-weight:600; font-size:13px;")
        self.btn_extract.clicked.connect(self._extract)

        self.btn_destroy = QPushButton("🗑  Détruire l'instance")
        self.btn_destroy.setFixedHeight(38)
        self.btn_destroy.setStyleSheet(f"background:#da3633; color:#fff; border-radius:6px; font-weight:600; font-size:13px;")
        self.btn_destroy.clicked.connect(self._destroy)

        btn_row.addWidget(self.btn_extract)
        btn_row.addWidget(self.btn_destroy)
        layout.addLayout(btn_row)

    def load(self, download_id: str, data: dict):
        self.current_id = download_id
        import json

        if not data.get("ready"):
            status = data.get("status", "en cours")
            self.verdict_label.setText(f"⏳ {status}")
            self.verdict_label.setStyleSheet(f"font-size:20px; color:{MUTED};")
            self.report_text.setPlainText("Le scan est toujours en cours. Rafraîchissez dans quelques instants.")
            self.score_bar.setValue(0)
            self.btn_extract.setEnabled(False)
            self.btn_destroy.setEnabled(True)
            return

        summary = data.get("summary", {})
        raw = data.get("raw", {})

        verdict = summary.get("verdict", "UNKNOWN")
        score = summary.get("score", 0)
        icon = summary.get("icon", "❓")
        color_map = {"CLEAN": GREEN, "SUSPICIOUS": ORANGE, "MALICIOUS": RED}
        color = color_map.get(verdict, MUTED)

        self.verdict_label.setText(f"{icon}  {verdict}")
        self.verdict_label.setStyleSheet(f"font-size:26px; font-weight:bold; color:{color};")

        self.score_bar.setValue(score)
        self.score_bar.setStyleSheet(f"""
            QProgressBar {{ border-radius:5px; background:{BORDER}; }}
            QProgressBar::chunk {{ border-radius:5px; background:{color}; }}
        """)
        self.score_label.setText(
            f"Score : {score}/100 — {summary.get('file_type','?')} — {summary.get('filename','')}"
        )

        self.report_text.setPlainText(json.dumps(raw, indent=2, ensure_ascii=False))
        self.btn_extract.setEnabled(verdict != "MALICIOUS")
        self.btn_destroy.setEnabled(True)

    def _extract(self):
        path, _ = QFileDialog.getSaveFileName(self, "Enregistrer le fichier", "", "Tous les fichiers (*)")
        if not path:
            return
        try:
            result = self.client.extract(self.current_id, path)
            QMessageBox.information(self, "Succès", f"Fichier extrait vers :\n{result.get('path')}")
        except Exception as e:
            QMessageBox.critical(self, "Erreur", str(e))

    def _destroy(self):
        if QMessageBox.question(
            self, "Confirmer", "Détruire définitivement cette instance ?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) == QMessageBox.StandardButton.Yes:
            self.client.destroy(self.current_id)
            self.setEnabled(False)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = SecureDownloadApp()
    window.show()
    sys.exit(app.exec())