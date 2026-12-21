# GHOSTRECON — direção visual

Estado atual do sistema visual do frontend React e dos templates. Tokens em
`src/theme/tokens.css`; este documento explica como usá-los. Contratos DOM,
NDJSON e de storage descritos em `README.md` continuam valendo e têm
precedência sobre qualquer decisão estética.

## Conceito: instrumento de campo

O GHOSTRECON é usado por um operador por horas, lendo logs, contando achados e
decidindo o próximo passo. A interface deve se comportar como um instrumento
de medição — osciloscópio, painel de controle de tráfego aéreo, caderno de
campo — e não como um "filme de hacker".

- **Grafite quente, não azul-noite.** Superfícies `--gr-bg-0…4`, separadas por
  hairlines `--gr-line-*`. Profundidade vem de um passo de superfície, não de
  brilho.
- **Um único acento: verdete** (`--gr-signal`, cobre oxidado). Usado para ação
  primária, foco, seleção, estado ativo e "ok". Nunca para decoração.
- **Severidade tem rampa própria**: `--gr-crit`, `--gr-high`, `--gr-med`,
  `--gr-low`, `--gr-info`. Cor de severidade só aparece em dado com
  severidade — não em botões ou títulos.
- **Tipo local, sem CDN.** `--gr-font-sans` para interface e leitura,
  `--gr-font-mono` para dados: alvos, URLs, IDs, logs, contagens, comandos.
  Sem Google Fonts: um scanner de OPSEC não deve vazar requisições para
  terceiros, e as páginas precisam funcionar em `file://`.
- **Densidade alta, ritmo claro.** Escala base 4px, raio contido (3–10px),
  linhas de 1px. Um painel por bloco de decisão.

## Regras de composição

1. Hierarquia por tamanho, peso e tinta (`--gr-ink-1…4`), não por cor.
2. Rótulos de seção: sans, 10.5–11.5px, peso 600, `letter-spacing` 0.06em,
   caixa alta permitida apenas em rótulos curtos. Nada de tracking 2–4px.
3. Títulos: `--gr-font-display`, peso 600, tracking levemente negativo.
4. Números e horários usam `font-variant-numeric: tabular-nums`.
5. Botão primário: fundo `--gr-signal`, tinta `--gr-signal-ink`. Secundário:
   superfície `--gr-bg-3` + linha `--gr-line-2`. Perigo: tinta `--gr-crit`
   sobre fundo neutro, preenchido só em confirmação destrutiva.
6. Badges só quando carregam dado real (contagem, severidade, estado vindo do
   servidor). "Ao vivo" só se houver stream ativo.
7. Estados vazios explicam o próximo passo em uma frase, sem ilustração.

## O que foi removido de propósito

- scanlines, grade de fundo, glow colorido (`box-shadow`/`text-shadow` neon),
  gradientes radiais decorativos;
- Orbitron, Rajdhani, Share Tech Mono, Syne e qualquer fonte remota;
- animações infinitas decorativas (fantasma flutuando, piscar, sway);
- emojis em rótulos, títulos e botões;
- tracking exagerado em caixa alta e texto ciano em tudo.

## Movimento

- Só `transform` e `opacity` animam. Nunca `height`, `width`, `top`, `left`.
- Hover/cor: `--gr-dur-2` (160ms). Pressão de botão: `scale(0.97)` em
  `--gr-dur-1`. Entrada de modal/popover: `gr-enter-pop` em `--gr-dur-3` com
  `--gr-ease-out`, `transform-origin` no gatilho quando possível.
- Gavetas e painéis laterais: `--gr-ease-drawer`.
- Loop só para estado real em andamento (ponto pulsando enquanto o pipeline
  roda, barra indeterminada enquanto há request aberto).
- `prefers-reduced-motion: reduce` zera durações (já tratado nos tokens).
- Ações repetidas centenas de vezes (filtros, abas, toggles) não ganham
  animação de entrada.

## Como os templates usam os tokens

Cada `<style>` em `templates/*.html` mantém seus nomes de variáveis legados
(`--bg`, `--accent`, `--text-dim`, …) remapeados para `--gr-*` no `:root`, para
que as regras existentes e os scripts de compatibilidade continuem
funcionando. Classes, IDs, atributos `data-*` e textos verificados por testes
não mudam por motivo estético.
