// Cross-module contract for the frontend.
//
// The files in static/js are classic scripts sharing one global scope: what a
// module exposes with `window.X = ...` is later called by another as `X()`.
// Without these declarations the type check flags both the assignment and the
// call; with them it flags ONLY unexpected names — which is exactly the case
// that left `window.globalDevices` permanently undefined (globalDevices is a
// `let` in core.js, not a window property, so it must NOT be added here).
//
// Add an entry ONLY together with its `window.X = ...` assignment.
// Regenerating: see docs/development.md.

// --- Vendored libraries (static/vendor), loaded via <script src>. ---
// `var` and not `const`: they are UMD and register themselves on window, so
// code reaches them both as `html2pdf` and as `window.html2pdf`.
declare var vis: any;
declare var Chart: any;
declare var html2pdf: any;
declare var Terminal: any;
declare var FitAddon: any;

// --- Cross-module exposures (window.X = ...) ---

// audit_checklist.js
declare var closeAuditWorkspace: any;
declare var closeNewAuditModal: any;
declare var closeTemplateItemModal: any;
declare var deleteTemplateItem: any;
declare var loadAuditChecklistTab: any;
declare var openAuditWorkspace: any;
declare var openNewAuditModal: any;
declare var openTemplateItemModal: any;
declare var saveAuditItem: any;
declare var submitNewAuditForm: any;
declare var submitTemplateItemForm: any;
declare var toggleTemplateEditor: any;
declare var viewAuditReport: any;
declare var viewAuditReportForId: any;

// cloud-backup.js
declare function loadCloudBackup(): Promise<void>;

// core.js
declare var _tenantIdentities: any;

// devices.js
declare var _activeSubnetScanJob: any;

// flow-analytics.js
declare var applySiemFilter: any;
declare var filterSiemEvents: any;
declare var loadFlowSiemTab: any;
declare var siemTenantParam: any;
declare var suppressSiemAlert: any;
declare var toggleEventDrawer: any;
declare var toggleSiemStream: any;

// interfaces.js
declare var loadInterfacesTab: any;
declare var saveSingleInterface: any;
declare var saveBulkSelection: any;
declare var clearBulkSelection: any;

// netsec-audit.js
declare var clearUploadedConfig: any;
declare var closeAuditReportModal: any;
declare var deleteAuditRun: any;
declare var downloadModalDocx: any;
declare var ensureHtml2Pdf: any;
declare var exportAuditReport: any;
declare var loadAuditHistory: any;
declare var loadNetSecAuditTab: any;
declare var openAuditReportModal: any;
declare var openAuditRun: any;
declare var renderAuditRulesTable: any;
declare var renderBenchmarkRequirements: any;
declare var runAuditScan: any;
declare var switchNetSecSubtab: any;
declare var toggleAuditDetail: any;
declare var toggleAuditSaveNameInput: any;

// config-drift.js
declare var loadConfigDriftTab: any;
declare var loadBlueprintTab: any;
declare var loadRoutesTab: any;
declare var rtModel: any;

// notifications.js
declare function loadNotificationsTab(): Promise<void>;

// ip-investigation.js
declare var loadIpInvestigationTab: any;

// policy-test.js
declare var loadPolicyTestTab: any;
declare var runPolicyTrace: any;
declare var switchPolicySubtab: any;
declare var usePolicyExample: any;

// observability.js
declare var trafSelectedTenants: any;

// redundancy.js
declare var closeCreateRedundancyModal: any;
declare var deleteRedundancyGroup: any;
declare var loadRedundancyTab: any;
declare var openCreateRedundancyModal: any;
declare var submitCreateRedundancyGroup: any;

// settings.js
declare var refreshProbeIdentitySelects: any;

// probe-agent.js
declare var closeAgentControlModal: any;
declare var fetchAgentInventory: any;
declare var openAgentControlModal: any;
declare var saveAgentInventory: any;
declare var toggleAgentDataFlow: any;
declare var triggerAgentConfigSave: any;
declare var triggerAgentRestart: any;
declare var triggerAgentLogs: any;
declare var triggerAgentSelfUpdate: any;

// threat-intel.js
declare var _threatScanBusy: any;
declare var _threatScanAgain: any;  // una selezione arrivata mentre la scansione era in corso
declare var _vwVendor: any;

// tutorials.js
declare var startTutorial: any;
declare var openTutorialsHub: any;
declare var closeTutorialsHub: any;
declare var initTutorialsOnboarding: any;
declare var resetTutorialsOnboarding: any;

// Names that already exist as a top-level declaration in some module AND are
// also re-exposed on window: only the 'window' half belongs here, otherwise the
// identifier is declared twice.
interface Window {
    downloadModalPdf: any;   // report-paginate.js, read from the audit preview iframe's parent
    downloadModalDocx: any;  // netsec-audit.js, read from the audit preview iframe's parent
    loadBlueprintTab: any;   // blueprint.js, called by switchTab
    bpPendingOrg: any;       // devices.js -> blueprint.js: organization to open
    rtPendingTrace: any;     // blueprint.js -> routes-view.js: trace target to open
    ptPendingContext: any;   // routes-view.js -> policy-test.js: flow/device context to inspect
    clsPendingTwin: any;     // core.js openNameTwins -> topology.js: device to open in the twins queue
    openManualConfigWizard: any; // manual-config.js, opened from devices.js rows
    openAddDevices: any;     // add-devices.js, opened by the inventory button and the palette
    openDeviceSummary: any;  // device-summary-pdf.js, opened from config-analyzer.js device cards
    loadAssetOnce: any;      // core.js
    createWizard: any;       // ui-wizard.js
    enhanceDeviceSelects: any; // ui-select-search.js
    globalSelectedTenant: any; // core.js
    tenantSelectSeed: any;   // core.js, used by every panel tenant select
    orgLabel: any;           // core.js, display name of a tenant key
    redundancyTenantChanged: any; // redundancy.js, called by applyGlobalTenant
    globalDeviceContext: any; // core.js
    fgtAdvisorMount: any;     // fortigate-management.js, reused by netsec-audit.js
    fgtCopyCli: any;          // fortigate-management.js, reused by netsec-audit.js
    loadTrafHygiene: any;     // observability.js, reused by netsec-audit.js
    loadFgtLiveTab: any;      // fortigate-management.js, called by core.js switchTab
    setGlobalDeviceContext: any; // core.js
    clearGlobalDeviceContext: any; // core.js
    openCommandPalette: any; // core.js
    closeCommandPalette: any; // core.js
    startTutorial: any;      // tutorials.js
    openTutorialsHub: any;   // tutorials.js
    closeTutorialsHub: any;  // tutorials.js
    initTutorialsOnboarding: any; // tutorials.js
    resetTutorialsOnboarding: any; // tutorials.js
    trafState: any;          // observability.js, read by flow-analytics.js
    _vwLoaded: any;          // threat-intel.js, first-load flag
    webkitAudioContext: any; // legacy Safari fallback in devices.js
    populateProbeOptions: any; // provisioning.js
    populateDevLocationOptions: any; // provisioning.js, called by devices.js
    pickLocation: any;       // core.js, asks which location of an organization
    updateTopologyMapNodeStatus: any; // topology.js, called from devices.js
    renderCheckList: any; // devices.js, called from topology.js
    switchMcpPane: any;   // settings.js
    openDeviceForm: any;  // devices.js, opened by the wizard's full-form link
    openNewTenant: any;   // devices.js, the "new tenant" dialog (Organizations, device form, wizard)
    openNewLocation: any; // devices.js, the location dialog in "create" mode, used by the wizard
}

