# Interface Qt Quick

![Interface Qt Quick com ranking de CPU, filtros e IDs de evidência de uma captura Linux perf aberta no Windows](../assets/qt-quick-cpu-hotspots.jpg)

Configure o executável opcional `etl2md-gui` com Qt 6.7 ou superior, incluindo Qt Quick, Qt Quick Controls, Qt Quick Dialogs e Qt Concurrent. No Windows use o compilador da mesma distribuição que o Qt. Este exemplo usa o Qt 6.7 e o MinGW 13.1 do instalador do Qt.

```powershell
$qt = 'C:/Qt6/6.7.0/mingw_64'
$compiler = 'C:/Qt6/Tools/mingw1310_64/bin'
$env:Path = "$compiler;$qt/bin;$env:Path"
cmake -S . -B build/qt-quick -G Ninja "-DCMAKE_CXX_COMPILER=$compiler/g++.exe" "-DCMAKE_PREFIX_PATH=$qt" -DCMAKE_BUILD_TYPE=Release -DETL2MD_BUILD_GUI=ON
cmake --build build/qt-quick --target etl2md-gui
.\build\qt-quick\src\gui\etl2md-gui.exe
```

Abra um ETL no Windows, um índice ETLI compatível ou um `perf.data`. A visão geral aparece primeiro. Em **Investigation** escolha uma análise, configure os filtros disponíveis e execute a consulta com **Run query** ou **Ctrl+Enter**. Para obter um ranking por representatividade, selecione **Group by** e preencha **Target coverage**. A aba **View guide** mostra os filtros e recursos oferecidos pelo motor para a captura e a análise selecionadas. **Copy** e **Save Markdown…** exportam a página atual.

Para executar em uma máquina Windows sem o SDK do Qt, use o `windeployqt` e copie as DLLs do mesmo MinGW usado na compilação.

```powershell
$dist = New-Item -ItemType Directory -Force build/qt-quick/dist
Copy-Item build/qt-quick/src/gui/etl2md-gui.exe $dist.FullName
windeployqt --release --no-compiler-runtime --qmldir src/gui (Join-Path $dist.FullName 'etl2md-gui.exe')
'libgcc_s_seh-1.dll', 'libstdc++-6.dll', 'libwinpthread-1.dll' | ForEach-Object {
    Copy-Item (Join-Path $compiler $_) $dist.FullName
}
```

Distribua o diretório inteiro com o executável, as DLLs e os módulos QML.
