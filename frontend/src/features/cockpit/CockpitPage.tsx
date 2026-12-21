import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  appendHeadMarkup,
  executeScripts,
  snapshotLegacyDocument,
} from '../../LegacyDocument';
import type { ReactUiPage } from '../../page-registry';
import { domNodeToReact, type DomToReactOptions } from '../../runtime/react-dom-tree';
import { FindingsPanel } from '../execution/FindingsView';
import {
  PipelineBar,
  ProgressDetail,
  ProgressFill,
  ProgressPercent,
  STAT_KEY_BY_ID,
  StatValue,
} from '../execution/PipelineView';
import {
  createExecutionStore,
  ExecutionStoreProvider,
  installExecutionStore,
} from '../execution/store';
import {
  isNativeRunFormControl,
  NativeRunFormControl,
} from '../run-form/RunFormControls';
import {
  createRunFormStore,
  initialRunFormState,
  installRunFormStore,
  RunFormStoreProvider,
  useRunFormState,
} from '../run-form/store';
import {
  CockpitHelpOverlays,
  isCockpitHelpNode,
} from '../help/CockpitHelpOverlays';
import { installNativeCockpitServices } from './native-services';
import { NeuroSploitAutoDialog } from '../neurosploit/NeuroSploitAutoDialog';
import { GhostIaLaunchCard } from '../artex/GhostIaLaunchCard';

type CockpitSectionProps = {
  children: ReactNode;
};

function CockpitHeader({ children }: CockpitSectionProps) {
  return children;
}

function CockpitOverlayLayer({ children }: CockpitSectionProps) {
  return children;
}

function parseCockpitBody(source: string): Node[] {
  const parsed = new DOMParser().parseFromString(source, 'text/html');
  parsed.querySelectorAll('script').forEach((script) => script.remove());
  return [...parsed.body.childNodes].filter((node) => !isCockpitHelpNode(node));
}

const executionDomOptions: DomToReactOptions = {
  replaceElement(element, key) {
    if (element.id === 'pipelineBar') return <PipelineBar key={key} />;
    if (element.id === 'autoModeModal') return <NeuroSploitAutoDialog key={key} />;
    if (element.matches('.findings-panel')) return <FindingsPanel key={key} />;
    if (element.id === 'progressFill') return <ProgressFill key={key} />;
    if (element.id === 'progressPct') return <ProgressPercent key={key} />;
    if (element.id === 'progressDetail') return <ProgressDetail key={key} />;
    if (isNativeRunFormControl(element)) {
      return <NativeRunFormControl element={element} key={key} />;
    }
    const stat = STAT_KEY_BY_ID[element.id];
    if (stat) {
      return (
        <StatValue
          className={element.getAttribute('class') || 'stat-val'}
          id={element.id}
          key={key}
          stat={stat}
        />
      );
    }
    return undefined;
  },
};

function renderCockpitNode(node: Node, index: number): ReactNode {
  const rendered = domNodeToReact(node, index, executionDomOptions);
  if (node.nodeType !== Node.ELEMENT_NODE) return rendered;
  const element = node as Element;
  if (element.matches('header.header')) {
    return <CockpitHeader key={index}>{rendered}</CockpitHeader>;
  }
  if (element.matches('.app')) {
    return <CockpitWorkspace element={element} key={index} />;
  }
  return <CockpitOverlayLayer key={index}>{rendered}</CockpitOverlayLayer>;
}

type CockpitWorkspacePanel = 'run' | 'modules' | 'tools' | 'activity';

const COCKPIT_WORKSPACE_PANELS: ReadonlyArray<{
  id: CockpitWorkspacePanel;
  label: string;
  eyebrow: string;
}> = [
  { id: 'run', label: 'Executar', eyebrow: 'Alvo e operação' },
  { id: 'modules', label: 'Módulos', eyebrow: 'Motores e testes' },
  { id: 'tools', label: 'Ferramentas', eyebrow: 'Centrais auxiliares' },
  { id: 'activity', label: 'Atividade', eyebrow: 'Histórico e inteligência' },
];

/*
 * Grupos de configuração do RUN. Cada filho do template é classificado pelo
 * controle que contém; o que não for reconhecido cai em "Outros ajustes", de
 * modo que nenhum nó do template se perde ou é renderizado duas vezes.
 */
type RunConfigGroupId = 'profile' | 'scope' | 'dorks' | 'opsec' | 'auth' | 'kali' | 'other';

const RUN_CONFIG_GROUPS: ReadonlyArray<{
  id: RunConfigGroupId;
  title: string;
  hint: string;
  advanced: boolean;
}> = [
  { id: 'profile', title: 'Perfil', hint: 'profundidade e presets de seleção', advanced: false },
  { id: 'scope', title: 'Escopo', hint: 'exclusões e cascata em subdomínios', advanced: false },
  { id: 'dorks', title: 'Dorks', hint: 'pesquisa Google e ritmo das abas', advanced: false },
  { id: 'opsec', title: 'Anonimato', hint: 'Tor, proxychains e identidade estável', advanced: true },
  { id: 'auth', title: 'Autenticação', hint: 'programa privado e FrameSeven', advanced: true },
  { id: 'kali', title: 'Kali', hint: 'scan ativo no ambiente local', advanced: true },
  { id: 'other', title: 'Outros ajustes', hint: 'controles adicionais', advanced: true },
];

function elementHas(element: Element, selector: string): boolean {
  return element.matches(selector) || element.querySelector(selector) !== null;
}

function classifyRunConfigChild(child: Element): RunConfigGroupId {
  if (elementHas(child, '#kaliPanel')) return 'kali';
  if (elementHas(child, '#ghostreconApiKeyInput, #authHeaderInput, #authCookieInput')) return 'auth';
  if (elementHas(child, '#anonModeToggle, #anonModeWrap')) return 'opsec';
  if (elementHas(child, '#modOutOfScope, #outOfScopeWrap, #subdomainCascadeToggle')) return 'scope';
  if (elementHas(child, '#exactMatch, #autoDorks, #dorkDelayMs, #maxDorkTabs')) return 'dorks';
  if (elementHas(child, '#reconProfileSelect, #fullPresetToggle, [onclick*="applySmartFastPreset"]')) {
    return 'profile';
  }
  return 'other';
}

/* Agrupamento das centrais auxiliares por finalidade operacional. */
const COCKPIT_TOOL_GROUPS: ReadonlyArray<{ id: string; title: string; ids: readonly string[] }> = [
  { id: 'maps', title: 'Mapas e grafos', ids: ['mitreMapBtn', 'cortexBtn'] },
  { id: 'traffic', title: 'Tráfego e motores', ids: ['historyHubBtn', 'vigoliumWorkbenchBtn'] },
  { id: 'reporting', title: 'Relatório e gestão', ids: ['reporteHubBtn', 'ghostdeskHubBtn'] },
  { id: 'offensive', title: 'Pós-exploração · só autorizado', ids: ['postexHubBtn', 'wifiPentestHubBtn'] },
];

function toolElementId(element: Element): string {
  return element.id || element.querySelector('button[id]')?.id || '';
}

function directElementChildren(element: Element | null): Element[] {
  return element ? [...element.children] : [];
}

function renderCockpitElements(elements: Element[], prefix: string): ReactNode[] {
  return elements.map((element, index) => (
    domNodeToReact(element, `${prefix}.${index}`, executionDomOptions)
  ));
}

function CockpitWorkspace({ element }: { element: Element }) {
  const [activePanel, setActivePanel] = useState<CockpitWorkspacePanel>('run');
  const [contextOpen, setContextOpen] = useState(false);
  useEffect(() => {
    const openGhostIa = () => setActivePanel('tools');
    window.addEventListener('ghostrecon:open-ghost-ia', openGhostIa);
    return () => window.removeEventListener('ghostrecon:open-ghost-ia', openGhostIa);
  }, []);
  const runForm = useRunFormState();
  const selectedModules = Object.values(runForm.modules).filter(Boolean).length;
  const totalModules = Object.keys(runForm.modules).length;
  const sidebar = element.querySelector(':scope > .sidebar');
  const main = element.querySelector(':scope > .main');
  const targetSection = sidebar?.querySelector(':scope > .target-section') || null;
  const modulesSection = sidebar?.querySelector(':scope > .modules-section') || null;

  if (!sidebar || !main || !targetSection || !modulesSection) {
    return domNodeToReact(element, 'workspace-fallback', executionDomOptions);
  }

  const targetChildren = directElementChildren(targetSection);
  const historyIndex = targetChildren.findIndex((child) => child.id === 'runsHistory');
  const activityStart = historyIndex > 0 ? historyIndex - 1 : targetChildren.length;
  const runChildren = targetChildren
    .slice(0, activityStart)
    .filter((child) => child.id !== 'autoModeModal');
  const activityChildren = targetChildren.slice(activityStart);
  const autoModal = targetChildren.find((child) => child.id === 'autoModeModal');
  const moduleChildren = directElementChildren(modulesSection);
  const batchWrapIndex = runChildren.findIndex((child) => child.id === 'batchWrap');
  const essentialsEnd = batchWrapIndex >= 0 ? batchWrapIndex + 1 : 0;
  const essentialChildren = runChildren.slice(0, essentialsEnd);
  const hubActions = runChildren.find((child) => child.matches('.hub-actions-wrap'));
  const progress = runChildren.find((child) => child.id === 'progressWrap');
  const hubRows = directElementChildren(hubActions || null);
  const primaryHubItems = directElementChildren(hubRows[0] || null);
  const commandItems = primaryHubItems.filter((child) => (
    child.id === 'runBtn' || child.id === 'autoRunBtn' || child.id === 'autoRagStatusCard'
  ));
  const toolItems = primaryHubItems.filter((child) => !commandItems.includes(child));
  const toolRows = hubRows.slice(1);
  const configurationChildren = runChildren.slice(essentialsEnd)
    .filter((child) => child !== hubActions && child !== progress);
  const extraWorkspaceChildren = directElementChildren(element)
    .filter((child) => child !== sidebar && child !== main);

  // Bloco ALVO primeiro; projeto e autorização vão para o contexto recolhível.
  const helpHead = essentialChildren.find((child) => child.matches('.sidebar-help-head'));
  const fileModeWarn = essentialChildren.find((child) => child.id === 'fileModeWarn');
  const domainIndex = essentialChildren.findIndex((child) => elementHas(child, '#domainInput'));
  const targetLabelIndex = domainIndex > 0 && essentialChildren[domainIndex - 1].matches('.section-label')
    ? domainIndex - 1
    : domainIndex;
  const targetLabel = targetLabelIndex >= 0 && targetLabelIndex !== domainIndex
    ? essentialChildren[targetLabelIndex]
    : undefined;
  const isPlacedEssential = (child: Element) => (
    child === helpHead || child === fileModeWarn || child === targetLabel
  );
  const targetFields = (domainIndex >= 0 ? essentialChildren.slice(domainIndex) : essentialChildren)
    .filter((child) => !isPlacedEssential(child));
  const contextChildren = domainIndex >= 0
    ? essentialChildren.slice(0, Math.max(targetLabelIndex, 0)).filter((child) => !isPlacedEssential(child))
    : [];

  const configGroups = RUN_CONFIG_GROUPS
    .map((group) => ({
      ...group,
      children: configurationChildren.filter((child) => classifyRunConfigChild(child) === group.id),
    }))
    .filter((group) => group.children.length > 0);
  const coreConfigGroups = configGroups.filter((group) => !group.advanced);
  const advancedConfigGroups = configGroups.filter((group) => group.advanced);

  const toolEntries = [...toolItems, ...toolRows];
  const knownToolIds = COCKPIT_TOOL_GROUPS.flatMap((group) => group.ids);
  const toolGroups = [
    ...COCKPIT_TOOL_GROUPS.map((group) => ({
      id: group.id,
      title: group.title,
      children: toolEntries.filter((child) => group.ids.includes(toolElementId(child))),
    })),
    {
      id: 'other',
      title: 'Outras centrais',
      children: toolEntries.filter((child) => !knownToolIds.includes(toolElementId(child))),
    },
  ].filter((group) => group.children.length > 0);

  const targetEmpty = !runForm.batchMode && !runForm.target.trim();
  const targetStatus = runForm.batchMode
    ? `${runForm.batchDomains.split(/\r?\n/).filter((value) => value.trim()).length} alvos no lote`
    : runForm.target.trim() || 'sem alvo';

  const renderConfigGroup = (group: (typeof configGroups)[number]) => (
    <section
      aria-labelledby={`cockpit-config-${group.id}`}
      className="cockpit-config-group"
      data-config-group={group.id}
      key={group.id}
    >
      <header className="cockpit-config-group-head">
        <h3 id={`cockpit-config-${group.id}`}>{group.title}</h3>
        <small>{group.id === 'profile' ? `${runForm.profile} · ${group.hint}` : group.hint}</small>
      </header>
      <div className="cockpit-config-group-body">
        {renderCockpitElements(group.children, `run-config-${group.id}`)}
      </div>
    </section>
  );

  return (
    <div className="app cockpit-workspace" data-active-workspace={activePanel}>
      <aside className="sidebar cockpit-sidebar" aria-label="Controles da operação">
        <div className="cockpit-sidebar-heading">
          <strong className="cockpit-sidebar-title">Operação</strong>
          <span
            className="cockpit-target-status"
            data-empty={targetEmpty ? 'true' : 'false'}
            title={targetStatus}
          >
            {targetStatus}
          </span>
          <span
            className="cockpit-sidebar-summary"
            title={`${selectedModules} de ${totalModules} módulos selecionados`}
          >
            {selectedModules}/{totalModules} módulos
          </span>
        </div>

        <nav className="cockpit-workspace-tabs" aria-label="Áreas do cockpit" role="tablist">
          {COCKPIT_WORKSPACE_PANELS.map((panel) => (
            <button
              aria-controls={`cockpit-panel-${panel.id}`}
              aria-selected={activePanel === panel.id}
              className="cockpit-workspace-tab"
              id={`cockpit-tab-${panel.id}`}
              key={panel.id}
              onClick={() => setActivePanel(panel.id)}
              role="tab"
              title={panel.eyebrow}
              type="button"
            >
              <span>{panel.label}</span>
            </button>
          ))}
        </nav>

        <div className="cockpit-sidebar-panels">
          <section
            aria-labelledby="cockpit-tab-run"
            className="cockpit-sidebar-panel"
            hidden={activePanel !== 'run'}
            id="cockpit-panel-run"
            role="tabpanel"
          >
            <div className="target-section cockpit-run-panel">
              <section className="cockpit-run-block cockpit-target-block" aria-label="Alvo">
                <div className="cockpit-target-head">
                  {targetLabel ? domNodeToReact(targetLabel, 'run-target-label', executionDomOptions) : (
                    <span className="cockpit-block-title">Alvo</span>
                  )}
                  {helpHead ? domNodeToReact(helpHead, 'run-help', executionDomOptions) : null}
                </div>
                {fileModeWarn ? domNodeToReact(fileModeWarn, 'run-file-warn', executionDomOptions) : null}
                <div className="cockpit-target-fields">
                  {renderCockpitElements(targetFields, 'run-target')}
                </div>
              </section>

              <section className="cockpit-command-shelf" aria-label="Comandos da operação">
                <div className="hub-actions-wrap cockpit-primary-actions">
                  <div>{renderCockpitElements(commandItems, 'run-action')}</div>
                </div>
                {progress ? domNodeToReact(progress, 'run-progress', executionDomOptions) : null}
              </section>

              {contextChildren.length > 0 ? (
                <section className="cockpit-run-block cockpit-context-block" data-open={contextOpen ? 'true' : 'false'}>
                  <button
                    aria-controls="cockpit-run-context"
                    aria-expanded={contextOpen}
                    className="cockpit-disclosure"
                    onClick={() => setContextOpen((value) => !value)}
                    type="button"
                  >
                    <span className="cockpit-disclosure-title">Contexto da operação</span>
                    <span className="cockpit-disclosure-hint">
                      <span className="cockpit-context-flag" data-flag="idle">projeto · engagement · identidade</span>
                      <span className="cockpit-context-flag" data-flag="project">projeto definido</span>
                      <span className="cockpit-context-flag" data-flag="engagement">engagement informado</span>
                    </span>
                    <span className="cockpit-disclosure-chevron" aria-hidden="true" />
                  </button>
                  <div className="cockpit-disclosure-body" hidden={!contextOpen} id="cockpit-run-context">
                    {renderCockpitElements(contextChildren, 'run-context')}
                  </div>
                </section>
              ) : null}

              <div className="cockpit-run-configuration">
                <div className="cockpit-section-heading">
                  <span>Escopo e perfil</span>
                </div>
                <div className="cockpit-config-stack">
                  {coreConfigGroups.map(renderConfigGroup)}
                </div>
                {advancedConfigGroups.length > 0 ? (
                  <>
                    <div className="cockpit-section-heading cockpit-section-heading--advanced">
                      <span>Avançado</span>
                    </div>
                    <div className="cockpit-config-stack">
                      {advancedConfigGroups.map(renderConfigGroup)}
                    </div>
                  </>
                ) : null}
              </div>
            </div>
          </section>
          <section
            aria-labelledby="cockpit-tab-tools"
            className="cockpit-sidebar-panel"
            hidden={activePanel !== 'tools'}
            id="cockpit-panel-tools"
            role="tabpanel"
          >
            <div className="target-section cockpit-tools-panel">
              <div className="cockpit-tool-group cockpit-tool-group--assistant">
                <h3 className="cockpit-tool-group-title">Assistente</h3>
                <div className="hub-actions-wrap cockpit-tools-grid cockpit-tools-grid--single">
                  <GhostIaLaunchCard />
                </div>
              </div>
              {toolGroups.map((group) => (
                <div className="cockpit-tool-group" data-tool-group={group.id} key={group.id}>
                  <h3 className="cockpit-tool-group-title">{group.title}</h3>
                  <div className="hub-actions-wrap cockpit-tools-grid">
                    {renderCockpitElements(group.children, `tool-${group.id}`)}
                  </div>
                </div>
              ))}
            </div>
          </section>
          <section
            aria-labelledby="cockpit-tab-modules"
            className="cockpit-sidebar-panel"
            hidden={activePanel !== 'modules'}
            id="cockpit-panel-modules"
            role="tabpanel"
          >
            <div className="modules-section cockpit-modules-panel">
              {renderCockpitElements(moduleChildren, 'modules')}
            </div>
          </section>
          <section
            aria-labelledby="cockpit-tab-activity"
            className="cockpit-sidebar-panel"
            hidden={activePanel !== 'activity'}
            id="cockpit-panel-activity"
            role="tabpanel"
          >
            <div className="target-section cockpit-activity-panel">
              {renderCockpitElements(activityChildren, 'activity')}
            </div>
          </section>
        </div>
      </aside>

      {domNodeToReact(main, 'workspace-main', executionDomOptions)}
      {autoModal ? domNodeToReact(autoModal, 'auto-modal', executionDomOptions) : null}
      {renderCockpitElements(extraWorkspaceChildren, 'workspace-extra')}
    </div>
  );
}

/**
 * Entrada React nativa do cockpit.
 *
 * O DOM passa integralmente pelo reconciler React. O controller
 * versionado continua temporariamente como adapter de comportamento; serviços,
 * findings, pipeline e streams são extraídos por domínio sem arriscar os 225 IDs
 * e 88 valores de módulo durante a transição.
 */
export function CockpitPage({ page }: { page: ReactUiPage }) {
  const executionStore = useMemo(() => createExecutionStore(), []);
  const runFormStore = useMemo(() => {
    let storage: Storage | null = null;
    try {
      storage = window.localStorage;
    } catch {
      storage = null;
    }
    return createRunFormStore(initialRunFormState(page.source, storage));
  }, [page.source]);
  const snapshot = useMemo(() => snapshotLegacyDocument(page.source), [page.source]);
  const bodyNodes = useMemo(() => parseCockpitBody(page.source), [page.source]);
  const body = useMemo(
    () => bodyNodes.map((node, index) => renderCockpitNode(node, index)),
    [bodyNodes],
  );
  const [runtimeError, setRuntimeError] = useState('');

  useEffect(() => {
    document.title = snapshot.title;
    document.documentElement.lang = snapshot.htmlLang;
    document.body.dataset.ghostreconReactPage = page.id;
    document.body.dataset.ghostreconNativeCockpit = '1';
    for (const [name, value] of snapshot.bodyAttributes) document.body.setAttribute(name, value);

    const headElements = snapshot.headMarkup
      .map((markup) => appendHeadMarkup(markup, page.id))
      .filter((element): element is HTMLElement => Boolean(element));
    const uninstallExecutionStore = installExecutionStore(window, executionStore);
    const uninstallRunFormStore = installRunFormStore(window, runFormStore);
    const uninstallNativeServices = installNativeCockpitServices(window);
    const runtimeKey = `ghostrecon-react-runtime:${page.id}`;
    if (document.body.dataset.ghostreconLegacyRuntime !== runtimeKey) {
      document.body.dataset.ghostreconLegacyRuntime = runtimeKey;
      delete document.body.dataset.ghostreconLegacyReady;
      executeScripts(snapshot.scripts, page.id)
        .then(() => {
          document.body.dataset.ghostreconLegacyReady = '1';
        })
        .catch((error: unknown) => {
          const message = error instanceof Error ? error.message : String(error);
          setRuntimeError(message);
          console.error('[GHOSTRECON UI] falha no controller do cockpit:', error);
        });
    }

    return () => {
      uninstallNativeServices();
      uninstallRunFormStore();
      uninstallExecutionStore();
      for (const element of headElements) element.remove();
    };
  }, [executionStore, page.id, runFormStore, snapshot]);

  return (
    <RunFormStoreProvider store={runFormStore}>
      <ExecutionStoreProvider store={executionStore}>
        {runtimeError ? (
          <div className="ghostrecon-react-runtime-error" role="alert">
            <strong>Falha ao iniciar o cockpit.</strong>
            <span>{runtimeError}</span>
          </div>
        ) : null}
        {body}
        <CockpitHelpOverlays source={page.source} />
      </ExecutionStoreProvider>
    </RunFormStoreProvider>
  );
}
