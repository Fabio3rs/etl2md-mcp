# Compilar, testar e empacotar

Use CMake 3.21 ou superior e um compilador C++23. Ajuste o caminho da toolchain aos seus arquivos. Para a interface Qt Quick, siga o [guia da GUI](usage/gui.md).

## Build e testes

No PowerShell, a partir da raiz do repositório, use o G++ e o Ninja do MinGW-w64. Colocar o diretório no início do `PATH` também disponibiliza as DLLs do compilador ao executar a CLI.

```powershell
$toolchain = 'C:\winlibsmingw64\bin'
$env:Path = "$toolchain;$env:Path"
cmake -S . -B build/gcc -G Ninja "-DCMAKE_CXX_COMPILER=$toolchain/g++.exe" -DCMAKE_BUILD_TYPE=Debug
cmake --build build/gcc
ctest --test-dir build/gcc --output-on-failure
.\build\gcc\etl2md.exe --help
.\build\gcc\etl2md.exe --version
```

Para compilar com Clang da mesma distribuição, use `clang++.exe` no lugar de `g++.exe` e `build/clang` em todos os comandos.

O CTest inclui testes do núcleo. Com Python 3.9 ou superior no Windows, também executa o servidor em stdio contra um ETL gerado no próprio teste, sem privilégios administrativos. O header nlohmann/json 3.12.0 vem no repositório, junto com sua licença MIT.

No Linux, instale um compilador C++23, o CMake e os headers do OpenSSL (`libssl-dev` no Ubuntu). Configure com `cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release`, compile com `cmake --build build/linux` e teste com `ctest --test-dir build/linux --output-on-failure`. O CTest portátil usa Python 3.9 ou superior para testar a CLI e o MCP sobre fixtures de perf. O workflow [Linux x64](../.github/workflows/linux-test.yml) executa esses testes e a fixture de símbolos ELF AArch64 no Ubuntu 24.04, sem coleta ao vivo. Para habilitar as capturas reais em uma máquina Linux com perf, configure também `ETL2MD_PERF_TEST_EXECUTABLE`.

## Gerar o ZIP portátil para Windows

O perfil recomendado usa GCC em Release com o `-O3` padrão do CMake e linkagem estática dos runtimes do MinGW-w64. O ZIP leva o executável da CLI e do MCP stdio, os guias de captura e consulta e as licenças de terceiros. O executável usa as DLLs do Windows para ETW e símbolos e roda sem colocar o MinGW no `PATH`. O CPack publica o ZIP e seu SHA-256. [Capturar ETL no Windows](capture-windows.md) · [Consultar via MCP](agent-guide.md)

O perfil estático também aplica essa linkagem aos executáveis de teste e ao gerador de ETL sintético, para que o CTest use o runtime incorporado nesses binários.

```powershell
$toolchain = 'C:/winlibsmingw64/bin'
$env:Path = "$toolchain;$env:Path"
cmake -S . -B build/windows-release -G Ninja "-DCMAKE_CXX_COMPILER=$toolchain/g++.exe" -DCMAKE_BUILD_TYPE=Release -DETL2MD_MINGW_STATIC_RUNTIME=ON
cmake --build build/windows-release
ctest --test-dir build/windows-release --output-on-failure
cpack --config build/windows-release/CPackConfig.cmake -C Release -B build/windows-release/dist
```

Para usar LTO, acrescente `-DETL2MD_RELEASE_IPO=ON` à configuração. Com GCC no Windows, defina `$env:MAKE = "$toolchain/mingw32-make.exe"` antes de compilar para selecionar o GNU Make usado pelo LTO paralelo. Para ThinLTO com Clang, use CMake 3.24 ou superior, selecione `clang++.exe` em uma pasta de build separada e passe `"-DCMAKE_CXX_FLAGS=-fuse-ld=lld -Qunused-arguments"`. Para comparar `-O2`, passe `"-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG"`. [Medições locais](validation.md#compilação-e-empacotamento-windows)

O workflow [Windows x64](../.github/workflows/windows-build.yml) usa llvmup para instalar WinLibs GCC com UCRT e roda o CTest antes de empacotar. O ZIP e o SHA-256 ficam em **Artifacts** na execução. Em uma execução de tag, o workflow anexa os arquivos que faltarem na release associada e confere o digest de cada anexo existente. Uma divergência em release editável gera erro. Em release imutável, os artefatos da execução ficam disponíveis para download. A publicação de uma release dispara uma execução para a tag, inclusive quando ela é criada depois do primeiro build.
