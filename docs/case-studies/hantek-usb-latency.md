# Hantek 1008C · de uma espera USB à configuração das faixas

Na abertura de uma gravação do LibreScope, uma leitura USB demorou **213,1157 ms**. O etl2md identificou o despacho e a conclusão na captura UCX. A equipe reproduziu a espera e usou marcadores ao redor de `read_bulk` para associar a operação a `apply(&HardwareConfiguration::ranges)` em `UsbDevice::sync_hardware_configuration`.

## Da captura ao código

1. **Compare a cauda.** No pipe do pico, o P99 dos pares bem-sucedidos no recorte `[0, 8) s` foi de **0,3492 ms** em visualização (1.777 pares) e **0,4027 ms** em gravação (1.720 pares). Os máximos e os achados de cauda ajudaram a separar o pico de partida das transferências usuais. O xperf confirmou as contagens e os percentis.
2. **Abra as evidências.** A ação de comparação abriu o despacho `E156` e a conclusão `E157` da gravação. Eles identificaram a sexta leitura IN da thread 15848. O pedido tinha 64 bytes e retornou um byte com sucesso.
3. **Reproduza sob as mesmas condições.** Duas execuções headless do binário original reproduziram a sexta leitura em **213,0969 ms** e **213,0597 ms**.
4. **Confirme com instrumentação.** Uma cópia isolada da revisão histórica `1d951637` recebeu marcadores ao redor da leitura. Nas duas execuções instrumentadas, o pareamento por PID, TID, bytes e tempo associou a sexta leitura à aplicação das faixas. As duas chamadas completas levaram **213,2089 ms** e **213,5871 ms**. As durações correspondentes no UCX foram **213,0603 ms** e **213,4678 ms**.

O tempo observado fica quase todo entre despacho e conclusão, no caminho síncrono WinUSB/dispositivo. As capturas deixam em aberto a parcela atribuível ao driver e a parcela atribuível ao Hantek.

## Repetir a investigação em outra captura

Abra as capturas de visualização e gravação no MCP. Confira `usb.io` em `describe` e rode `compare` para `usb.transfer.ns`, selecionando janelas equivalentes e o mesmo pipe. Confira o P99, o máximo e a contagem de pares. Siga o atalho de cauda para `findings` e inspecione os IDs de despacho e conclusão. Compare também um recorte após a partida.

Quando a mesma captura contém arquivo, disco ou escalonamento, as ações do achado abrem rankings de atividade durante o intervalo USB. Use a identidade, o caminho e os timestamps das linhas para decidir quais relações precisam de instrumentação adicional.

[Protocolo de captura e medições originais](../validation.md#atribuição-da-espera-usb-na-abertura) · [Como gravar ETL](../capture-windows.md) · [Guia MCP](../agent-guide.md)
