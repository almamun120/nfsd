#pragma once
#include <QMainWindow>
#include <QSystemTrayIcon>
#include <memory>

#include "../core/nfs_server.h"

class QTableWidget;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QCheckBox;
class QLabel;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow();
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent* e) override;

private slots:
    void addExport();
    void editExport();
    void removeExport();
    void toggleServer();
    void appendLog(const QString& s);
    void addFirewallRules();
    void onTray(QSystemTrayIcon::ActivationReason r);
    void updateButtons();

private:
    void load();
    void save();
    void addRow(const QString& alias, const QString& path, const QString& allowed, bool rw);
    void refreshAddresses();
    bool askExport(QString& alias, QString& path, QString& allowed, bool& rw);

    nfsd::NfsServer server_;
    QTableWidget* table_;
    QPlainTextEdit* log_;
    QPushButton *add_, *edit_, *remove_, *start_, *fw_;
    QSpinBox *nfsPort_, *pmPort_;
    QCheckBox *pmEnable_, *autoStart_;
    QLabel* addrs_;
    QSystemTrayIcon* tray_;
    bool reallyQuit_ = false;
};
