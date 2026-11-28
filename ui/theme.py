"""Standar visual bersama: jarak 8 px, kontrol 40 px, warna navy/biru."""
STYLESHEET = """
QMainWindow, QWidget#workspace { background: #F5F7FB; }
QWidget { color: #172B49; font-family: 'Poppins'; font-size: 14px; }
QPushButton { font-weight: 500; }
_MessageActions QPushButton#moduleSecondary { font-size: 12px; font-weight: 500; }
DatabasePage QPushButton#modulePrimary { font-size: 13px; }
QFrame#sidebar { background: #142741; border: none; }
QFrame#sidebar QLabel { color: #AFC0D5; background: transparent; }
QLabel#brand { color: #FFFFFF; font-size: 17px; font-weight: 700; }
QLabel#brandMark { color: white; background: #29496D; border-radius: 12px;
    font-size: 20px; font-weight: 700; }
QLabel#sideCaption { font-size: 11px; letter-spacing: 1px; color: #8CA4C1; }
QPushButton#navActive { background: #29496D; color: white; border: none;
    border-radius: 8px; text-align: left; padding: 12px 16px; font-weight: 600; }
QPushButton#navActive:hover { background: #33577F; }
QPushButton#navReady { background: transparent; color: #D7E2F0;
    border: none; border-radius: 8px; text-align: left; padding: 12px 16px; }
QPushButton#navReady:hover { background: #203B5B; }
QPushButton#navPending { background: transparent; color: #8CA4C1;
    border: none; text-align: left; padding: 12px 16px; }
QLabel#navStatus { color: #8CA4C1; font-size: 11px; padding-left: 16px; }
QLabel#eyebrow { color: #61748D; font-size: 11px; font-weight: 600; letter-spacing: 1px; }
QLabel#pageTitle { font-size: 28px; font-weight: 700; }
QLabel#muted { color: #61748D; }
QLabel#small { color: #61748D; font-size: 12px; }
QLabel#badge { background: #E8EFFA; color: #315A91; border-radius: 12px;
    padding: 6px 12px; font-size: 12px; font-weight: 600; }
QFrame#hero { background: #EAF0F8; border: 1px solid #DCE5F0; border-radius: 12px; }
QLabel#heroTitle { font-size: 23px; font-weight: 700; background: transparent; }
QLabel#heroText { color: #526984; background: transparent; }
QFrame#panel { background: #FFFFFF; border: 1px solid #E0E6EE; border-radius: 12px; }
QLabel#sectionTitle { font-size: 17px; font-weight: 600; }
QLabel#metric { font-size: 30px; font-weight: 700; }
QLabel#emptyIcon { color: #406591; background: #EDF2F9; border-radius: 12px;
    font-size: 24px; }
QPushButton#feature { background: #F7F9FC; border: 1px solid #E0E6EE;
    border-radius: 8px; padding: 10px 14px; text-align: left; font-weight: 600; }
QPushButton#feature:disabled { color: #536A85; background: #F7F9FC; }
QPushButton#feature:hover { background: #EAF0F8; border-color: #BAC8D9; }
QLineEdit#documentSearch { background: white; border: 1px solid #D4DEEA;
    border-radius: 8px; padding: 0 12px; selection-background-color: #315A91; }
QLineEdit#documentSearch:focus { border: 1px solid #608ED0; }
QPushButton#addDocument { background: #E8EFF8; color: #61748D;
    border: 1px solid #D4DEEA; border-radius: 8px; padding: 0 16px; font-weight: 600; }
QPushButton#addDocument:enabled { background: #315A91; color: white; border-color: #315A91; }
QPushButton#addDocument:enabled:hover { background: #29496D; }
QLineEdit#formInput, QComboBox#formInput, QTextEdit#formInput, QPlainTextEdit#formInput {
    background: white; border: 1px solid #D4DEEA; border-radius: 8px;
    padding: 8px 12px; selection-background-color: #315A91; }
QLineEdit#formInput:focus, QComboBox#formInput:focus, QTextEdit#formInput:focus, QPlainTextEdit#formInput:focus {
    border-color: #608ED0; }
QLabel#fieldLabel { font-weight: 600; }
QLabel#validationError { color: #B33A3A; font-size: 12px; }
QPushButton#secondaryButton { background: #F7F9FC; border: 1px solid #D4DEEA;
    border-radius: 8px; padding: 0 16px; }
QPushButton#secondaryButton:hover { background: #EAF0F8; }
QPushButton#modulePrimary, QPushButton#moduleSecondary {
    border: 1px solid #D4DEEA; border-radius: 8px; padding: 0 16px; font-weight: 600; }
QPushButton#modulePrimary { background: #315A91; color: white; border-color: #315A91; }
QPushButton#modulePrimary:hover { background: #29496D; border-color: #29496D; }
QPushButton#modulePrimary:disabled { background: #E8EFF8; color: #78889C; border-color: #D4DEEA; }
QPushButton#moduleSecondary { background: #F7F9FC; color: #31506F; }
QPushButton#moduleSecondary:hover { background: #EAF0F8; }
QPushButton#moduleSecondary:disabled { background: #F7F9FC; color: #8B99AA; }
QDialog#moduleDetails { background: #F5F7FB; }
QLabel[tone="success"] { color: #206548; font-weight: 600; }
QLabel[tone="error"] { color: #B33A3A; font-weight: 600; }
QPushButton#cryptoProcess { background: #E8EFF8; color: #61748D;
    border: 1px solid #D4DEEA; border-radius: 8px; padding: 0 12px; }
QPushButton#cryptoProcess:enabled { background: #F7F9FC; color: #315A91; font-weight: 600; }
QPushButton#cryptoProcess:enabled:hover { background: #EAF0F8; }
QTabWidget#cryptoTabs::pane { border: none; }
QTabWidget#cryptoTabs QTabBar::tab { background: transparent; color: #61748D;
    padding: 12px 10px; border-bottom: 2px solid #E0E6EE; font-size: 12px; }
QTabWidget#cryptoTabs QTabBar::tab:selected { color: #315A91;
    border-bottom: 2px solid #315A91; font-weight: 600; }
QTabWidget#cryptoTabs QTabBar::tab:disabled { color: #8B99AA; }
QTabWidget#cryptoModes::pane { border: none; }
QTabWidget#cryptoModes QTabBar::tab { background: transparent; color: #61748D;
    padding: 10px 20px; border-bottom: 2px solid #E0E6EE; }
QTabWidget#cryptoModes QTabBar::tab:selected { color: #315A91;
    border-bottom: 2px solid #315A91; font-weight: 600; }
QPushButton:focus { border: 2px solid #608ED0; }
QScrollArea { border: none; background: transparent; }
QScrollBar:vertical { background: #EDF1F6; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #BAC8D9; border-radius: 5px; min-height: 32px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""
