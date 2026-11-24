# Niralis — R0: retomada e reconciliação da baseline

**Data da análise:** 23/11/2026. **Branch:** `main`. **Objetivo:** registrar o estado antes de novas funcionalidades. Foram executadas apenas verificações locais da lista R0. Nenhum arquivo foi corrigido, descartado, commitado ou publicado; nenhum serviço ou configuração do host foi tocado.

## Conclusão executiva

A baseline compilável está verde no estado atual da árvore de trabalho: formatação, check, testes, build, Clippy e verificação de whitespace passaram. Isso valida coerência automatizada no ambiente local, mas não comprova ciclo operacional completo em hardware. A evidência fornecida pelo usuário de uma sessão Niri iniciada em hardware real é relevante, porém o encerramento, liberação de recursos, recuperação, reboot e novo login na revisão atual seguem sem evidência consolidada.

O estado Git está nominalmente sincronizado com `origin/main`, mas o working tree não representa apenas o commit remoto: contém 88 arquivos rastreados modificados, 13 arquivos novos e o relatório anterior `RELATORIO_PROJETO.md`. A análise das mudanças sugere uma grande refatoração ativa do supervisor e da gestão de assento/VT, junto a recuperação persistente, PAM/IPC e SELinux. Esses arquivos não rastreados são parte material do código em análise e não entram em `git diff --stat` convencional.

## 1. Estado Git e inventário local

O commit atual é `bee32c5` (`2026-08-16`), igual ao `origin/main` na última atualização das referências remotas. O log mostra desenvolvimento concentrado entre julho e agosto de 2026, com alterações finais no catálogo e execução de Wayland. Não há commits locais à frente ou atrás do upstream.

A árvore contém 88 arquivos rastreados modificados e 13 novos não rastreados. O diff rastreado totaliza 2.835 inserções e 798 remoções. Entre os não rastreados estão 12 módulos Rust e `RELATORIO_PROJETO.md`. O relatório gerado nesta etapa também é novo.

| Grupo | Escopo observado | Interpretação e atenção |
| --- | --- | --- |
| Supervisor/admissão e execução por assento | `supervisor_loop/admission.rs` (+713 linhas) e `admission_tests.rs` (+924), construção, mensagens, estados pending/running/release e novos módulos `seat_*`, `pending_persistence.rs`, `release_recovery.rs` | Mudança arquitetural expressiva: admissão, descoberta/contexto de assento, execução e persistência. O volume e a divisão em arquivos ainda novos sugerem trabalho em progresso; precisa de revisão integrada e confirmação do ciclo completo. |
| Recuperação persistente e reboot | `recovery/persistent.rs` (+168/-), VT, startup recovery, logind, release, testes e novos `persistent_identity.rs`, `persistent_record.rs`, `previous_boot_history.rs`, `vt_post.rs` | Continuação de recuperação durável e prova de identidade/estado. Há testes extensos, mas não substituem reboot físico. O conjunto mexe em invariantes de quarentena e disponibilidade do assento. |
| PAM/login e protocolo | `login_transaction.rs`, `pam_prompt.rs`, `launch_protocol.rs`, `launch_completion.rs`, `public_api.rs`; em `niralisd`, handler, socket/NSS, connection e backend | Alterações transversais do fluxo de login, ligação de requisições e conexão/identidade. Novos `niralisd/src/handler/contracts.rs` e mudanças de contrato pedem revisão conjunta cliente-servidor-worker. |
| Worker, VT e smoke | pre-open PAM, contratos e testes VT, builders/fixtures e ciclo de vida | Ajusta integração PAM/VT e infraestrutura de smoke. A guarda de sessão gráfica real está presente e foi preservada na análise. Há riscos de divergência entre fixtures e comportamento de kernel/logind. |
| SELinux | `selinux/niralis.te` (+7 linhas) | Amplia política para observações do novo fluxo; não houve compilação da política nem validação AVC nesta baseline automatizada. |
| Relatórios | `RELATORIO_PROJETO.md` recém-gerado antes desta tarefa | Documento produzido na retomada anterior, não parte do upstream. |

Não foi possível atribuir com segurança cada alteração a uma fase numerada apenas pelo `git diff`: a árvore tem mudanças simultâneas em múltiplos marcos e os próprios comentários/documentos preservam nomenclatura de etapas distintas. Não é possível identificar autor, intenção ou completude de cada edição a partir do estado Git sozinho. Como solicitado, nenhuma tentativa de separar em commits ou reformatar o trabalho foi feita.

## 2. Roadmap A3 e nível de evidência

A leitura cruzada da documentação e do código indica implementação substancial nos fluxos A3, mas a nomenclatura não está suficientemente consolidada para marcar todas as subdivisões como concluídas. Em particular, `docs/a3-4-3c-reboot-validation.md` é um roteiro de validação com requisitos e failpoints; ele não reporta que o smoke físico foi executado com sucesso. `docs/recovery-administration.md` documenta o procedimento e a semântica da administração de quarentena, não um resultado operacional observado.

| Fase | Estado que o código/documentos sustentam | Evidência e lacuna |
| --- | --- | --- |
| A3.1 | Há suporte de supervisor/ack ligado à persistência de transição. O comentário em `runtime/supervisor_ack.rs` diz que A3.1 usa esse ponto entre `PayloadScopePrepared` e `CommitExec`. | A frase é um marcador de integração, não um relatório de aprovação. Mudanças locais em admissão e persistência precisam ser reconciliadas com o contrato. Não se deve declarar A3.1 concluída sem mapa de critérios e testes específicos. |
| A3.2 | O código contém caminho `Running` e lifecycle, mas `runtime/pam_session/opened_running.rs` comenta que A3.2 “will use it” para encerramento limitado de scope. | Evidência textual explícita de que ao menos aquela integração estava planejada. O estado do encerramento precisa de demonstração ponta a ponta; os testes determinísticos de lifecycle não provam ação de systemd/logind no host. |
| A3.3 | Esta amostra do repositório não encontrou documento ou matriz de aceite suficiente que defina A3.3 e suas subdivisões com critérios e resultados. | Não classificar como concluída. Mapear nomes/fases a commits, testes e evidência de execução é uma ação de reconciliação pendente. |
| A3.4.1 / A3.4.2 | Módulos e testes cobrem recuperação de VT e administração explícita; comentário em `vt_admin_effects.rs` identifica o adapter administrativo como A3.4.2. | Há implementação e fixtures/determinismo. A operação root é descrita, e pode haver harness de VT sacrificial; nenhum resultado desta validação foi executado nesta rodada. |
| A3.4.3a | `persistent_storage.rs` declara que 3a trata ledgers antigos como evidência e não migra um registro. | Evidência de uma decisão de compatibilidade/recuperação em código. Isso não certifica o comportamento após reboot real. |
| A3.4.3b | A família `previous_boot` tem planejamento, inspeção, finalização e testes de retomada; a árvore contém um harness físico dedicado. | A cobertura de failpoints em processos novos é evidência determinística valiosa. Evidência de hardware e reinício permanece pendente salvo artefatos/resultados externos, que não foram fornecidos nesta tarefa. |
| A3.4.3c | `docs/a3-4-3c-reboot-validation.md` especifica fronteiras de interrupção, evidências esperadas e smoke físico com boot IDs e estado persistente. | O documento define como validar, não registra execução. O próprio roteiro diz para reportar o smoke físico como pendente quando o host não estiver disponível. Estado físico: **não comprovado nesta revisão**. |

### Categorias de validação

- **Código implementado:** existem módulos e adapters concretos para sessão, worker, recuperação, VT, logind, persistência e administração.
- **Testes determinísticos/fixtures:** workspace tem cobertura expressiva de protocolos, estados, falhas e processos auxiliares. A bateria completa passou nesta máquina.
- **Validação integrada:** os nomes de testes incluem integração com fixtures de DBus/systemd/processos, mas a suite não equivale a serviços reais no host. Esta rodada não iniciou daemon instalado ou realizou login.
- **Evidência física:** o relato do usuário confirma que Niri iniciou em hardware real com PAM, SELinux Enforcing, logind e session-worker em uma ocasião. Não há nesta sessão registro consolidado de logout/encerramento, liberação de VT/scope, recuperação, reboot e novo login na revisão atual.

## 3. Baseline automatizada

Executado no diretório de trabalho atual, em sequência. Logs brutos ficaram em `/tmp/niralis-r0-*.log`.

| Verificação | Resultado | Observações |
| --- | --- | --- |
| `cargo fmt --all -- --check` | PASS | exit 0; sem saída. |
| `cargo check --workspace --all-targets` | PASS | exit 0; todos os crates/targets verificados. Sem warnings no trecho final. |
| `cargo test --workspace` | PASS | exit 0; 633 aprovados, 0 falhas, 3 ignorados, distribuídos em 81 resumos de execução. Doc-tests também passaram (sem testes em alguns crates). |
| `cargo build --workspace` | PASS | exit 0. |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | exit 0; sem warnings. |
| `git diff --check` | PASS | exit 0; sem erros de whitespace nos arquivos rastreados modificados. Arquivos não rastreados não são cobertos por este comando. |

Dependências ausentes ou falhas de ambiente: **nenhuma observada**. O build compilou `pam-sys` e os crates do workspace. O ambiente e os arquivos de lock/cache são os desta execução; isso não demonstra reprodutibilidade em distribuições diferentes.

As verificações Cargo podem atualizar artefatos em `target/`; não alteraram fontes, conforme a inspeção final do estado. Os comandos da lista não envolvem instalação, execução do daemon, root, VT físico ou login gráfico.

## 4. Riscos, inconsistências e possíveis regressões

1. **A árvore local grande e mista** torna fácil atribuir uma regressão ao conjunto errado. O upstream verde/igual não contém estas alterações locais. Revisões futuras precisam usar esta árvore exata como baseline ou registrar um snapshot identificável.
2. **Arquivos novos não aparecem no diff estatístico padrão.** O volume de novas abstrações de assento e recuperação é relevante, e deve ser revisto junto dos módulos modificados que os importam.
3. **Semântica crítica do supervisor mudou em vários pontos.** Admissão, retenção pending, release e recovery afetam a propriedade dos recursos e quando um assento pode ser marcado livre. Aprovação de unit tests não prova ausência de deadlock, corrida com desconexão do cliente, daemon replacement, nem correção de estado com systemd/logind reais.
4. **Nomes de fases no código não formam um roadmap executável.** Marcadores como “A3.2 will use it” coexistem com cobertura e componentes posteriores; isso pode indicar comentários desatualizados, integração parcial ou fase incompleta. É necessário reconciliar com a fonte de verdade do roadmap.
5. **Documentação de segurança contraditória.** `docs/security.md` descreve capabilities já implementadas e, em outras seções, lista execução gráfica, VT e logind como fora de escopo. O README também está atrás do código. Isso afeta operação e confiança nas garantias descritas.
6. **SELinux não validado nesta execução.** A alteração da política e os caminhos de inspeção de `/proc` requerem compilação/instalação em ambiente dedicado e conferência de AVCs; isso foi deliberadamente excluído para não tocar no host.
7. **Encerramento e recovery físico não confirmados.** VT ocupado, sessões com descendentes que escapam do grupo, falha de liberação de scope, queda do daemon e reinício são cenários que exigem integração/host. A documentação reconhece que falha de inspeção deve manter quarentena e que não há retry automático.
8. **Saída de testes e builds é limitada à máquina atual.** Testes ignorados (3) precisam ser identificados e justificados antes do aceite final, principalmente se forem de integração/ambiente.

## 5. Validações físicas pendentes

Em host ou VM descartável e com procedimento de recuperação documentado:

- iniciar sessão real usando a mesma revisão/código e registrar commit mais hash/snapshot das alterações locais;
- provar sequência completa PAM authenticate/account/open/close e confirmar limpeza de sessão nos logs;
- encerrar normalmente e confirmar saída do compositor, worker, filho/probe, scope systemd/logind e liberação do assento/VT;
- cobrir encerramento forçado, cancelamento/desconexão de cliente e falha do daemon, verificando ausência de processos órfãos e comportamento de quarentena;
- validar `EBUSY` com o harness sacrificial, inspeção de proveniência e retry administrativo explícito, sem usar VT de usuário;
- executar os dois limites de interrupção/reboot descritos em `docs/a3-4-3c-reboot-validation.md`, conferindo boot IDs, journal persistente e ausência de replay de ações proibidas;
- após reboot e resolução do registro, provar novo login gráfico e logout limpo;
- repetir com SELinux Enforcing e coletar AVCs, estados de systemd/logind e identificadores de sessão;
- registrar cada execução como evidência datada, distinguindo sucesso de fixtures, VM e hardware real.

Nenhuma dessas ações foi realizada nesta baseline. Não executar smoke físico antes de confirmar o método de recuperação do host e isolar o VT de teste.

## 6. Próxima etapa recomendada e critérios de aceite

A próxima etapa deve ser **reconciliação do código local e dos critérios A3**, sem adicionar funcionalidade: produzir uma tabela de rastreabilidade para cada critério A3/subfase com arquivos, testes nomeados, resultado automatizado e evidência de integração/física; marcar cada item como implementado, determinístico, integrado, fisicamente validado ou pendente. Em paralelo, revisar em diff os novos módulos de assento e as mudanças em `admission`, `pending`, `release` e recuperação como uma unidade.

A baseline pode ser aprovada para avançar à revisão técnica quando: (a) 88 modificados e 13 novos estiverem inventariados em um snapshot revisável sem perda; (b) testes ignorados forem identificados por nome e motivo; (c) cada A3 tiver critério de aceite verificável; (d) inconsistências em README/security forem reconciliadas com o código; (e) os seis comandos automatizados acima continuarem verdes no snapshot candidato. A aprovação de operação depende adicionalmente de evidência física completa de encerramento, recovery, reboot e novo login com a mesma revisão, preservando boot IDs e logs.

## Fontes examinadas

Git status, log recente, diff/numstat; `docs/a3-4-3c-reboot-validation.md`, `docs/recovery-administration.md`, `docs/security.md`, `README.md`; configuração e unidade systemd; estruturas de `crates/niralis-session` e `crates/niralis-session-worker`; `smoke.rs`; scripts de instalação e smoke; fontes de recuperação, supervisor e fixtures. Comandos exatos e resumos de saída estão nos logs `/tmp/niralis-r0-{fmt,check,test,build,clippy,diff}.log` desta máquina.
