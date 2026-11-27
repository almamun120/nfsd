#include "mainwindow.h"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStyle>
#include <QTableWidget>
#include <QVBoxLayout>

MainWindow::MainWindow() {
    setWindowTitle(tr("NFS Server for PXE live boot"));
    resize(860, 640);

    table_ = new QTableWidget(0, 4, this);
    table_->setHorizontalHeaderLabels({tr("Export name"), tr("Folder"), tr("Allowed hosts"), tr("Access")});
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->hide();

    add_ = new QPushButton(tr("Add..."));
    edit_ = new QPushButton(tr("Edit..."));
    remove_ = new QPushButton(tr("Remove"));
    auto* btns = new QVBoxLayout;
    btns->addWidget(add_);
    btns->addWidget(edit_);
    btns->addWidget(remove_);
    btns->addStretch();
    auto* expRow = new QHBoxLayout;
    expRow->addWidget(table_, 1);
    expRow->addLayout(btns);
    auto* expBox = new QGroupBox(tr("Shared folders"));
    expBox->setLayout(expRow);

    nfsPort_ = new QSpinBox;
    nfsPort_->setRange(1, 65535);
    nfsPort_->setValue(2049);
    pmPort_ = new QSpinBox;
    pmPort_->setRange(1, 65535);
    pmPort_->setValue(111);
    pmEnable_ = new QCheckBox(tr("Run portmapper (port 111)"));
    pmEnable_->setChecked(true);
    autoStart_ = new QCheckBox(tr("Start the server when this program opens"));
    auto* form = new QFormLayout;
    form->addRow(tr("NFS / MOUNT port"), nfsPort_);
    form->addRow(pmEnable_, pmPort_);
    form->addRow(autoStart_);
    auto* setBox = new QGroupBox(tr("Settings"));
    setBox->setLayout(form);

    start_ = new QPushButton(tr("Start server"));
    start_->setMinimumHeight(36);
    fw_ = new QPushButton(tr("Allow in Windows Firewall"));
    addrs_ = new QLabel;
    addrs_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    addrs_->setWordWrap(true);

    log_ = new QPlainTextEdit;
    log_->setReadOnly(true);
    log_->setMaximumBlockCount(5000);

    auto* top = new QHBoxLayout;
    top->addWidget(setBox);
    auto* actions = new QVBoxLayout;
    actions->addWidget(start_);
    actions->addWidget(fw_);
    actions->addWidget(addrs_);
    actions->addStretch();
    top->addLayout(actions, 1);

    auto* central = new QWidget;
    auto* lay = new QVBoxLayout(central);
    lay->addWidget(expBox, 2);
    lay->addLayout(top);
    lay->addWidget(new QLabel(tr("Log")));
    lay->addWidget(log_, 3);
    setCentralWidget(central);

    tray_ = new QSystemTrayIcon(style()->standardIcon(QStyle::SP_DriveNetIcon), this);
    auto* menu = new QMenu(this);
    menu->addAction(tr("Show"), this, [this] { showNormal(); activateWindow(); });
    menu->addAction(tr("Start / Stop"), this, &MainWindow::toggleServer);
    menu->addSeparator();
    menu->addAction(tr("Quit"), this, [this] { reallyQuit_ = true; close(); });
    tray_->setContextMenu(menu);
    tray_->setToolTip(tr("NFS Server"));
    connect(tray_, &QSystemTrayIcon::activated, this, &MainWindow::onTray);
    if (QSystemTrayIcon::isSystemTrayAvailable()) tray_->show();

    connect(add_, &QPushButton::clicked, this, &MainWindow::addExport);
    connect(edit_, &QPushButton::clicked, this, &MainWindow::editExport);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this] { editExport(); });
    connect(remove_, &QPushButton::clicked, this, &MainWindow::removeExport);
    connect(start_, &QPushButton::clicked, this, &MainWindow::toggleServer);
    connect(fw_, &QPushButton::clicked, this, &MainWindow::addFirewallRules);
    connect(table_, &QTableWidget::itemSelectionChanged, this, &MainWindow::updateButtons);
#ifndef Q_OS_WIN
    fw_->setEnabled(false);
    fw_->setToolTip(tr("Windows only"));
#endif

    server_.setLogger([this](const std::string& s) {
        QString msg = QString::fromStdString(s);
        QMetaObject::invokeMethod(this, [this, msg] { appendLog(msg); }, Qt::QueuedConnection);
    });

    load();
    refreshAddresses();
    updateButtons();
    if (autoStart_->isChecked() && table_->rowCount() > 0) toggleServer();
}

MainWindow::~MainWindow() {
    server_.setLogger(nullptr);
    server_.stop();
}

void MainWindow::closeEvent(QCloseEvent* e) {
    save();
    if (!reallyQuit_ && tray_->isVisible() && server_.running()) {
        hide();
        tray_->showMessage(tr("NFS Server"), tr("Still running in the tray."), QSystemTrayIcon::Information, 3000);
        e->ignore();
        return;
    }
    e->accept();
    qApp->quit();
}

void MainWindow::onTray(QSystemTrayIcon::ActivationReason r) {
    if (r == QSystemTrayIcon::Trigger || r == QSystemTrayIcon::DoubleClick) { showNormal(); activateWindow(); }
}

void MainWindow::appendLog(const QString& s) {
    log_->appendPlainText(QDateTime::currentDateTime().toString("HH:mm:ss  ") + s);
}

void MainWindow::updateButtons() {
    bool run = server_.running();
    bool sel = table_->currentRow() >= 0;
    add_->setEnabled(!run);
    edit_->setEnabled(!run && sel);
    remove_->setEnabled(!run && sel);
    nfsPort_->setEnabled(!run);
    pmPort_->setEnabled(!run);
    pmEnable_->setEnabled(!run);
    start_->setText(run ? tr("Stop server") : tr("Start server"));
}

void MainWindow::refreshAddresses() {
    QStringList l;
    for (const auto& a : QNetworkInterface::allAddresses())
        if (a.protocol() == QAbstractSocket::IPv4Protocol && !a.isLoopback()) l << a.toString();
    addrs_->setText(tr("This PC's IPv4 address(es):\n%1\n\nKernel option:\nnetboot=nfs nfsroot=%2:/<export name>")
                        .arg(l.join(", "), l.isEmpty() ? QString("IP") : l.first()));
}

bool MainWindow::askExport(QString& alias, QString& path, QString& allowed, bool& rw) {
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Shared folder"));
    auto* aliasEd = new QLineEdit(alias);
    auto* pathEd = new QLineEdit(path);
    auto* allowEd = new QLineEdit(allowed);
    allowEd->setPlaceholderText(tr("empty = everyone, e.g. 192.168.1.0/24, 10.0.0.5"));
    auto* browse = new QPushButton(tr("Browse..."));
    auto* pathRow = new QHBoxLayout;
    pathRow->addWidget(pathEd, 1);
    pathRow->addWidget(browse);
    auto* form = new QFormLayout;
    form->addRow(tr("Folder"), pathRow);
    form->addRow(tr("Export name"), aliasEd);
    form->addRow(tr("Allowed hosts"), allowEd);
    auto* rwCb = new QCheckBox(tr("Allow writing (clients can create, change and delete files)"));
    rwCb->setChecked(rw);
    form->addRow(rwCb);
    auto* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* lay = new QVBoxLayout(&dlg);
    lay->addLayout(form);
    lay->addWidget(bb);
    dlg.resize(560, dlg.sizeHint().height());
    connect(bb, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(browse, &QPushButton::clicked, &dlg, [&] {
        QString d = QFileDialog::getExistingDirectory(&dlg, tr("Choose folder"), pathEd->text());
        if (d.isEmpty()) return;
        pathEd->setText(QDir::toNativeSeparators(d));
        if (aliasEd->text().trimmed().isEmpty() || aliasEd->text() == "/")
            aliasEd->setText("/" + QDir(d).dirName().toLower().replace(' ', '_'));
    });
    if (dlg.exec() != QDialog::Accepted) return false;
    alias = aliasEd->text().trimmed();
    if (!alias.startsWith('/')) alias.prepend('/');
    path = pathEd->text().trimmed();
    allowed = allowEd->text().trimmed();
    rw = rwCb->isChecked();
    if (path.isEmpty() || alias == "/") {
        QMessageBox::warning(this, tr("Shared folder"), tr("Choose a folder and an export name such as /ubuntu."));
        return false;
    }
    if (rw && allowed.isEmpty() &&
        QMessageBox::warning(this, tr("Writable folder"),
                             tr("Writing is enabled and \"Allowed hosts\" is empty. Every computer that can reach this PC "
                                "could then change or delete the files, with no password.\n\nKeep it anyway?"),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return false;
    return true;
}

void MainWindow::addRow(const QString& alias, const QString& path, const QString& allowed, bool rw) {
    int r = table_->rowCount();
    table_->insertRow(r);
    table_->setItem(r, 0, new QTableWidgetItem(alias));
    table_->setItem(r, 1, new QTableWidgetItem(path));
    table_->setItem(r, 2, new QTableWidgetItem(allowed));
    table_->setItem(r, 3, new QTableWidgetItem(rw ? tr("Read-write") : tr("Read-only")));
    table_->item(r, 3)->setData(Qt::UserRole, rw);
}

void MainWindow::addExport() {
    QString a, p, h;
    bool rw = false;
    if (askExport(a, p, h, rw)) { addRow(a, p, h, rw); save(); }
    updateButtons();
}

void MainWindow::editExport() {
    int r = table_->currentRow();
    if (r < 0 || server_.running()) return;
    QString a = table_->item(r, 0)->text(), p = table_->item(r, 1)->text(), h = table_->item(r, 2)->text();
    bool rw = table_->item(r, 3)->data(Qt::UserRole).toBool();
    if (askExport(a, p, h, rw)) {
        table_->item(r, 0)->setText(a);
        table_->item(r, 1)->setText(p);
        table_->item(r, 2)->setText(h);
        table_->item(r, 3)->setText(rw ? tr("Read-write") : tr("Read-only"));
        table_->item(r, 3)->setData(Qt::UserRole, rw);
        save();
    }
}

void MainWindow::removeExport() {
    int r = table_->currentRow();
    if (r >= 0) { table_->removeRow(r); save(); }
    updateButtons();
}

void MainWindow::toggleServer() {
    if (server_.running()) {
        server_.stop();
        tray_->setToolTip(tr("NFS Server - stopped"));
    } else {
        std::vector<nfsd::ExportEntry> ex;
        for (int r = 0; r < table_->rowCount(); ++r)
            ex.push_back({table_->item(r, 0)->text().toStdString(), table_->item(r, 1)->text().toUtf8().toStdString(),
                          table_->item(r, 2)->text().toStdString(), !table_->item(r, 3)->data(Qt::UserRole).toBool()});
        nfsd::Options o;
        o.nfsPort = uint16_t(nfsPort_->value());
        o.portmapPort = uint16_t(pmPort_->value());
        o.enablePortmap = pmEnable_->isChecked();
        std::string err;
        if (!server_.start(ex, o, err)) {
            appendLog(tr("ERROR: %1").arg(QString::fromStdString(err)));
            QMessageBox::warning(this, tr("Cannot start"), QString::fromStdString(err));
        } else {
            tray_->setToolTip(tr("NFS Server - running"));
            refreshAddresses();
        }
    }
    save();
    updateButtons();
}

void MainWindow::addFirewallRules() {
#ifdef Q_OS_WIN
    struct R { QString name; QString proto; int port; };
    QList<R> rules = {{"NFS Server (TCP)", "TCP", nfsPort_->value()}, {"NFS Server (UDP)", "UDP", nfsPort_->value()}};
    if (pmEnable_->isChecked()) {
        rules << R{"NFS Portmap (TCP)", "TCP", pmPort_->value()} << R{"NFS Portmap (UDP)", "UDP", pmPort_->value()};
    }
    QStringList errs;
    for (const auto& r : rules) {
        QProcess::execute("netsh", {"advfirewall", "firewall", "delete", "rule", "name=" + r.name});
        int rc = QProcess::execute("netsh", {"advfirewall", "firewall", "add", "rule", "name=" + r.name, "dir=in", "action=allow",
                                            "protocol=" + r.proto, "localport=" + QString::number(r.port), "profile=private,domain"});
        if (rc != 0) errs << r.name;
    }
    if (errs.isEmpty()) {
        appendLog(tr("Firewall rules added (Private and Domain networks)."));
    } else {
        QMessageBox::warning(this, tr("Firewall"),
                             tr("Could not add rules. Run this program as Administrator and try again.\nFailed: %1").arg(errs.join(", ")));
    }
#endif
}

void MainWindow::load() {
    QSettings s("nfsd", "nfsd-gui");
    nfsPort_->setValue(s.value("nfsPort", 2049).toInt());
    pmPort_->setValue(s.value("pmPort", 111).toInt());
    pmEnable_->setChecked(s.value("pmEnable", true).toBool());
    autoStart_->setChecked(s.value("autoStart", false).toBool());
    int n = s.beginReadArray("exports");
    for (int i = 0; i < n; ++i) {
        s.setArrayIndex(i);
        addRow(s.value("alias").toString(), s.value("path").toString(), s.value("allowed").toString(), s.value("rw", false).toBool());
    }
    s.endArray();
}

void MainWindow::save() {
    QSettings s("nfsd", "nfsd-gui");
    s.setValue("nfsPort", nfsPort_->value());
    s.setValue("pmPort", pmPort_->value());
    s.setValue("pmEnable", pmEnable_->isChecked());
    s.setValue("autoStart", autoStart_->isChecked());
    s.beginWriteArray("exports");
    for (int i = 0; i < table_->rowCount(); ++i) {
        s.setArrayIndex(i);
        s.setValue("alias", table_->item(i, 0)->text());
        s.setValue("path", table_->item(i, 1)->text());
        s.setValue("allowed", table_->item(i, 2)->text());
        s.setValue("rw", table_->item(i, 3)->data(Qt::UserRole).toBool());
    }
    s.endArray();
}
