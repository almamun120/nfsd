#include <QApplication>

#include "mainwindow.h"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName("nfsd-gui");
    app.setQuitOnLastWindowClosed(false);
    MainWindow w;
    w.show();
    return app.exec();
}
