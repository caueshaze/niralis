# Relatório do projeto Niralis

**Análise:** 23 de novembro de 2026. **Escopo:** leitura estática do repositório e das alterações presentes na árvore de trabalho. Este relatório não é uma auditoria de segurança, nem prova de funcionamento em uma máquina real. Não foram executados build, testes, instalação ou login durante esta análise.

## Visão geral e situação

O Niralis é um projeto Rust para gerenciamento de login e sessões gráficas Linux, orientado a Wayland. Seu objetivo é receber pedidos locais de login, autenticar via PAM, descobrir e iniciar sessões e acompanhar seu encerramento e recuperação. O workspace declara versão `0.1.0` e licenças MIT ou Apache-2.0. A implementação já vai além da fundação descrita no README: há código para descoberta de sessões instaladas, processos dedicados, VT, logind, isolamento, execução e recuperação persistente. A existência desses caminhos não comprova que um fluxo gráfico completo funcione em todas as distribuições.

Na consulta remota feita nesta conversa, `main` e `origin/main` estavam no mesmo commit `bee32c5`, sem commits locais à frente ou atrás. A árvore examinada também tinha **88 arquivos rastreados modificados e 13 arquivos novos não rastreados**. Portanto, o conteúdo descrito inclui trabalho local ainda não publicado e não equivale necessariamente ao commit remoto. O diff dos arquivos rastreados registrava 2.835 inserções e 798 remoções; esse número não inclui os arquivos novos.

O projeto apresenta atenção considerável a limites de confiança e cenários de falha, com muitos testes e fixtures no código. A maturidade operacional, porém, não pode ser inferida da quantidade de testes: nesta análise eles não foram executados, e o repositório inclui instruções de validação física cuja execução e resultado não foram demonstrados. O caminho gráfico real tem uma guarda explícita para smoke, conforme `crates/niralis-session-worker/src/smoke.rs`; não se deve apresentar o projeto como substituto de produção já validado.

## Organização

| Componente | Responsabilidade observada |
| --- | --- |
| `niralisd` | Processo principal, configuração, socket local, tratamento de requisições, limites e ligação com o supervisor de sessões. |
| `niralis-protocol` | Tipos serializáveis compartilhados e protocolo versionado do cliente/greeter. |
| `niralis-auth` | Abstrações e implementações de autenticação, inclusive mock e PAM. |
| `niralis-discovery` | Descoberta e filtragem de usuários e sessões, leitura de arquivos desktop, validação e preparação dos comandos. |
| `niralis-session` | Contratos de lançamento, supervisão, comunicação com worker, recuperação e administração. |
| `niralis-session-worker` | Processo por tentativa, transação PAM, preparação da sessão, filho, isolamento e ciclo de vida. Contém também os executáveis auxiliares child e probe. |
| `niralisctl` | Cliente de terminal para status, usuários, sessões, login e administração de recuperação. |

A configuração de exemplo fica em `config/niralis.toml.example`; há arquivo PAM de exemplo, unidades systemd, política SELinux e scripts para instalação, diagnóstico e testes especializados. O workspace usa, entre outras dependências, `serde`, `zbus`, `pam`, `tracing` e `zeroize`.

## Arquitetura e fluxo

```mermaid
flowchart TD
    A[Cliente / futuro greeter] -->|socket Unix e protocolo| B[niralisd]
    B --> C[Descoberta de usuários e catálogo de sessões]
    B --> D[Supervisor de sessão]
    D -->|protocolo privado| E[Worker por tentativa]
    E --> F[PAM e NSS]
    E --> G[VT, logind e scope systemd]
    E --> H[Session child: credenciais e isolamento]
    H --> I[Probe: validação após exec]
    I -->|commit do lançamento| J[Sessão gráfica]
    D --> K[Registro persistente e recuperação]
    L[niralisctl recovery como root] -->|socket administrativo| K
```

O diagrama resume o caminho previsto no código; decisões de configuração, falhas e modos mock podem alterar o percurso. `seat0` aparece como política central no exemplo e nas notas de implementação; não se deve assumir suporte completo a múltiplos assentos.

### Entrada e protocolo

O daemon expõe um socket Unix local, por padrão `/run/niralis/niralisd.sock`. O protocolo de greeter em `crates/niralis-protocol/src/greeter.rs` está na versão 2 e possui handshake, identidade e época da conexão, identificação de requisição, sequência monotônica, assento e limites de tamanho. As operações declaradas incluem status, usuários, sessões, login e cancelamento. A sessão é identificada por um identificador opaco; a senha tem tamanho limitado, representação de depuração ocultada e limpeza de memória no tipo correspondente. Essas medidas reduzem exposição e ambiguidade, mas não substituem revisão independente dos caminhos completos.

O `niralisctl` oferece `status`, `users`, `sessions`, `login` e comandos de recuperação. Login exige `--password-stdin`, evitando senha diretamente nos argumentos. O CLI é uma ferramenta operacional; não há crate de interface gráfica de greeter no workspace, embora a configuração mencione `/usr/bin/niralis-greeter`. Uma interface visual, acessibilidade e experiência de usuário final não podem ser avaliadas como implementadas a partir deste repositório.

### Descoberta e preparação

A descoberta consulta usuários por NSS e aplica filtros configuráveis, como UID mínimo e exclusão de root. Sessões são obtidas de diretórios configurados de arquivos `.desktop`; o exemplo ativa Wayland e desativa X11. O catálogo prepara uma especificação interna de execução, enquanto o cliente recebe metadados e um identificador de sessão. O código possui módulos para identidade, catálogo, confiança, parsing e preparação do lançamento.

As notas de segurança descrevem resolução sem shell, caminhos confiáveis e validação de propriedade e permissões para os arquivos de sessão. Também reconhecem uma janela de corrida entre validação de caminho e uso. Alterações locais e diferenças entre versões dos documentos exigem conferir o código antes de tratar qualquer garantia documentada como definitiva.

### Autenticação e lançamento

No modo PAM com launcher worker, o daemon verifica a solicitação e supervisiona um processo dedicado, em vez de manter a transação PAM principal no daemon. O worker autentica, obtém o usuário canônico retornado pelo PAM, resolve UID, GID e grupos via NSS e abre a sessão PAM. A transação permanece associada ao ciclo de vida supervisionado para permitir seu encerramento depois da sessão.

O lançamento passa por um filho dedicado, com redução de privilégios e verificações de identidade, capacidades e descritores. As notas de segurança descrevem uma passagem pelo probe após `exec`, com verificação antes de autorizar a execução final. O ambiente gráfico é construído por política própria, e o código inclui integração com SELinux, logind, scopes systemd e VT. Essas etapas procuram evitar que dados do cliente ou do ambiente herdado determinem privilégios e identidade.

O código inclui uma guarda específica para execução gráfica real controlada por variáveis de ambiente e watchdog. A existência de caminhos de execução e dessa guarda indica uma fase de validação controlada; não comprova que a sessão real tenha sido exercitada nesta análise. Erros no lançamento, falhas PAM e cancelamentos atravessam fronteiras de processos e precisam de validação integrada, além dos testes de unidade.

### Encerramento e recuperação

O supervisor acompanha processos e recursos, incluindo a liberação de sessão, scope e VT. Há registros persistentes, recuperação após reinício e tratamento de quarentena quando não é seguro declarar um assento livre. O documento `docs/recovery-administration.md` descreve inspeção e tentativa explícita de liberar VT por um socket separado, restrito a UID 0. O procedimento exige identificação e sequência exatas; um resultado indeterminado exige reconhecimento explícito. Falha de observação não é tratada como prova de que o VT esteja livre.

`docs/a3-4-3c-reboot-validation.md` descreve testes determinísticos com interrupções e um procedimento físico separado para reinício. Ele especifica evidências esperadas, mas a existência do procedimento não demonstra que esses testes físicos passaram. O mecanismo é sofisticado, com custo correspondente de manutenção e necessidade de observabilidade e instruções operacionais claras.

## Usabilidade e operação

Para desenvolvimento há configuração mock e comandos no README; para operação há exemplo de PAM, serviço systemd, instalador e smoke de instalação. O exemplo configura `seat0`, sessão padrão `niri`, PAM e worker, de modo que pressupõe ambiente Linux apropriado, dependências de desenvolvimento e integração com serviços do sistema. O README lista caminhos instalados e relata que o instalador executa testes por padrão. Essas instruções alteram o sistema se executadas: devem ser revisadas no contexto do ambiente alvo.

A experiência atual favorece desenvolvedores e administradores. Não há interface gráfica incluída para selecionar usuário, inserir credenciais ou tratar erros. O CLI exige entrada de senha por stdin, útil para automação, mas menos direta para uso interativo. Configuração, instalação PAM, política SELinux e investigação de falhas exigem conhecimento de sistema. A documentação não estabelece claramente uma matriz de distribuições, compositores e cenários de login efetivamente validados.

## Documentação existente e inconsistências

- `README.md`: visão geral, dependências, mock, instalação e PAM. Sua introdução ainda descreve apenas inicialização mock e lista cinco crates, embora o workspace tenha sete. A seção PAM diz que sessão gráfica não é iniciada, o que não descreve adequadamente os caminhos posteriores de código.
- `docs/security.md`: descreve fronteiras e garantias detalhadas, mas contém seções de fases diferentes e afirmações conflitantes: apresenta handoff para compositor e integração de VT em algumas partes e, em outras, declara execução gráfica, logind e VT fora de escopo. Não deve ser lido como contrato uniforme do estado atual.
- `docs/recovery-administration.md`: procedimento de recuperação e semântica da quarentena.
- `docs/a3-4-3c-reboot-validation.md`: desenho de validação de reinicialização e smoke físico, com distinção entre fixtures e evidência física.
- `selinux/README.md`: documentação própria da política. Os scripts e os testes também contêm informações úteis, mas não substituem um guia de arquitetura atualizado.

## Melhorias recomendadas

1. **Estabelecer o estado real da versão.** Separar e revisar as alterações locais, registrar o escopo de cada conjunto e executar as verificações em uma revisão reproduzível. Publicar uma matriz que distinga mock, integração, VM e hardware real, com data e resultado.
2. **Atualizar a documentação principal e de segurança.** Substituir afirmações de fases antigas por descrição única do estado atual, enumerar os sete crates, explicar a guarda gráfica e declarar as limitações. Vincular cada garantia a código e testes relevantes.
3. **Concluir a experiência de login.** Definir se o greeter será um projeto separado; documentar seu contrato, entrega e ciclo de vida. Projetar acessibilidade, mensagens de erro, seleção de sessão, cancelamento, teclado e recuperação de conexão. Avaliar entrada interativa segura no CLI.
4. **Validar integração real progressivamente.** Cobrir instalação limpa, PAM/NSS, logind, systemd, SELinux, VT, login, logout, encerramento inesperado e reinício em VM e hardware dedicado. Registrar evidências e falhas sem confundir fixtures com validação física.
5. **Automatizar verificações reproduzíveis.** O repositório não apresenta diretório `.github` nesta árvore; estabelecer CI adequado para formatação, compilação e testes sem privilégios, com instruções separadas para testes root e físicos. Documentar dependências por distribuição e versões suportadas.
6. **Reduzir riscos de segurança remanescentes.** Revisar a janela de corrida de validação de executáveis, as limitações de fechamento PAM e contenção de descendentes documentadas em `docs/security.md`; confirmar no código atual se cada limitação ainda se aplica. Solicitar auditoria independente antes de uso sensível.
7. **Facilitar manutenção e diagnóstico.** Documentar máquinas de estados, protocolos e propriedade dos recursos; manter tabela de erros e recuperação, exemplos de logs sem segredos e critérios de compatibilidade. A quantidade de módulos e fixtures torna essas referências especialmente úteis.
8. **Preparar distribuição.** Definir empacotamento, atualização e remoção, política de configuração/PAM/SELinux, versionamento dos protocolos e migração de registros persistentes. A unidade referencia `man:niralisd(8)`; disponibilizar e manter a página de manual correspondente.

## Fontes examinadas

`Cargo.toml`, `README.md`, `config/niralis.toml.example`, `config/pam/niralis`, `systemd/niralisd.service`, `docs/security.md`, `docs/recovery-administration.md`, `docs/a3-4-3c-reboot-validation.md`, `crates/niralis-protocol/src/greeter.rs`, `crates/niralisctl/src/main/commands.rs`, estrutura dos crates e scripts, além de `git status`, diff estatístico e comparação com `origin/main`. A análise é estática e amostral: não foi feita leitura linha a linha de todos os arquivos nem avaliação independente de todas as garantias.
