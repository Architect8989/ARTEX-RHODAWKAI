export const queryKeys = {
  agents: () => ["agents"] as const,
  settings: () => ["settings"] as const,
  noiseStatus: () => ["noiseStatus"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  tools: () => ["tools"] as const,
  llmProfiles: () => ["llmProfiles"] as const,
  interceptRules: () => ["interceptRules"] as const,
  interceptGetToolConfig: () => ["interceptGetToolConfig"] as const,
  interceptGetJudgeConfig: () => ["interceptGetJudgeConfig"] as const,
  interceptJudgeUsage: (days: number) => ["interceptJudgeUsage", days] as const,
  assetInterceptRules: () => ["assetInterceptRules"] as const,
  notifyMeta: () => ["notifyMeta"] as const,
  notifyChannels: () => ["notifyChannels"] as const,
  notifyDeliveriesAll: () => ["notifyDeliveries"] as const,
  notifyDeliveries: (q: { channelId?: number; state?: string; page: number; pageSize: number }) =>
    ["notifyDeliveries", q] as const,
  chatBridges: () => ["chatBridges"] as const,
  llmPool: () => ["llmPool"] as const,
  llmRetryPolicy: () => ["llmRetryPolicy"] as const,
  previewLLMPolicy: (input: string) => ["previewLLMPolicy", input] as const,
  skills: () => ["skills"] as const,
  missingSkills: () => ["missingSkills"] as const,
  skillVisibilityAll: () => ["skillVisibility"] as const,
  skillVisibility: (name: string) => ["skillVisibility", name] as const,
  skillUsage: (name: string, limit: number) => ["skillUsage", name, limit] as const,
  readSkillFile: (name: string, file: string) => ["readSkillFile", name, file] as const,
  taskJepa: (taskId: string) => ["taskJepa", taskId] as const,
  // Scope authority (PR7/PR8): the compiled sealed manifests feeding the Scope
  // Compiler panel and the Create Task manifest selector.
  scopeManifests: (limit = 100) => ["scopeManifests", limit] as const,
  // PEP audit-chain verification of one task's ledger (PR5); invalidated by the
  // header badge's on-demand refresh.
  taskAuditVerify: (taskId: string) => ["taskAuditVerify", taskId] as const,
  // Live USD budget breaker snapshot (PR11); invalidated immediately on
  // budget_warning / budget_breach SSE events.
  taskBudget: (taskId: string) => ["taskBudget", taskId] as const,
};
