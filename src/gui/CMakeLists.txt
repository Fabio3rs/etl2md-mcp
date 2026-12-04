find_package(Qt6 6.7 REQUIRED COMPONENTS Quick QuickControls2 Concurrent)
qt_standard_project_setup(REQUIRES 6.7)

qt_add_executable(etl2md-gui WIN32 main.cpp)
qt_add_qml_module(etl2md-gui
    URI Etl2md
    SOURCES report_controller.cpp report_controller.hpp
    QML_FILES Main.qml
)
target_link_libraries(etl2md-gui PRIVATE
    etl2md_core Qt6::Quick Qt6::QuickControls2 Qt6::Concurrent)
