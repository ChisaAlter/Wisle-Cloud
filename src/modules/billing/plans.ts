export type SandboxMachineSize = 's_1c2g' | 's_2c2g' | 'm_2c4g';
export type SubscriptionPlanId = 'free' | 'pro' | 'max';

export interface SandboxMachineSpec {
  id: SandboxMachineSize;
  label: string;
  vcpu: number;
  cpuLimit: string;
  memoryGb: number;
  memoryLimit: string;
  pidsLimit: number;
  minuteMultiplier: number;
  overageUsdCentsPerHour: number;
  overageCnyCentsPerHour: number;
}

export interface SubscriptionPlanSpec {
  id: SubscriptionPlanId;
  name: string;
  priceUsdCents: number;
  priceCnyCents: number;
  annualMonthlyUsdCents: number;
  annualMonthlyCnyCents: number;
  includedComputeMinutes: number;
  maxConcurrentSandboxes: number;
  allowedMachineSizes: SandboxMachineSize[];
  defaultMachineSize: SandboxMachineSize | null;
  allowCloudSandbox: boolean;
  allowHandoff: boolean;
  allowBundleSync: boolean;
  sandboxDiskGb: number;
  bundleStorageGb: number;
  maxSyncedCredentials: number;
}

export const SANDBOX_MACHINE_SIZES: readonly SandboxMachineSize[] = ['s_1c2g', 's_2c2g', 'm_2c4g'];
export const SUBSCRIPTION_PLAN_IDS: readonly SubscriptionPlanId[] = ['free', 'pro', 'max'];

export const SANDBOX_MACHINE_SPECS: Readonly<Record<SandboxMachineSize, SandboxMachineSpec>> = {
  s_1c2g: {
    id: 's_1c2g',
    label: '1 vCPU · 2 GB',
    vcpu: 1,
    cpuLimit: '1',
    memoryGb: 2,
    memoryLimit: '2g',
    pidsLimit: 256,
    minuteMultiplier: 1,
    overageUsdCentsPerHour: 5,
    overageCnyCentsPerHour: 35,
  },
  s_2c2g: {
    id: 's_2c2g',
    label: '2 vCPU · 2 GB',
    vcpu: 2,
    cpuLimit: '2',
    memoryGb: 2,
    memoryLimit: '2g',
    pidsLimit: 512,
    minuteMultiplier: 1,
    overageUsdCentsPerHour: 5,
    overageCnyCentsPerHour: 35,
  },
  m_2c4g: {
    id: 'm_2c4g',
    label: '2 vCPU · 4 GB',
    vcpu: 2,
    cpuLimit: '2',
    memoryGb: 4,
    memoryLimit: '4g',
    pidsLimit: 512,
    minuteMultiplier: 2,
    overageUsdCentsPerHour: 10,
    overageCnyCentsPerHour: 70,
  },
};

export const SUBSCRIPTION_PLANS: Readonly<Record<SubscriptionPlanId, SubscriptionPlanSpec>> = {
  free: {
    id: 'free',
    name: 'Free',
    priceUsdCents: 0,
    priceCnyCents: 0,
    annualMonthlyUsdCents: 0,
    annualMonthlyCnyCents: 0,
    includedComputeMinutes: 0,
    maxConcurrentSandboxes: 0,
    allowedMachineSizes: [],
    defaultMachineSize: null,
    allowCloudSandbox: false,
    allowHandoff: false,
    allowBundleSync: false,
    sandboxDiskGb: 0,
    bundleStorageGb: 0,
    maxSyncedCredentials: 10,
  },
  pro: {
    id: 'pro',
    name: 'Pro',
    priceUsdCents: 990,
    priceCnyCents: 4990,
    annualMonthlyUsdCents: 820,
    annualMonthlyCnyCents: 4150,
    includedComputeMinutes: 18000,
    maxConcurrentSandboxes: 1,
    allowedMachineSizes: ['s_1c2g', 's_2c2g', 'm_2c4g'],
    defaultMachineSize: 's_1c2g',
    allowCloudSandbox: true,
    allowHandoff: true,
    allowBundleSync: true,
    sandboxDiskGb: 20,
    bundleStorageGb: 5,
    maxSyncedCredentials: 100,
  },
  max: {
    id: 'max',
    name: 'Max',
    priceUsdCents: 1990,
    priceCnyCents: 9900,
    annualMonthlyUsdCents: 1650,
    annualMonthlyCnyCents: 8200,
    includedComputeMinutes: 45000,
    maxConcurrentSandboxes: 3,
    allowedMachineSizes: ['s_1c2g', 's_2c2g', 'm_2c4g'],
    defaultMachineSize: 'm_2c4g',
    allowCloudSandbox: true,
    allowHandoff: true,
    allowBundleSync: true,
    sandboxDiskGb: 50,
    bundleStorageGb: 20,
    maxSyncedCredentials: 500,
  },
};

export const PLAN_TIER_RANK: Readonly<Record<SubscriptionPlanId, number>> = {
  free: 0,
  pro: 1,
  max: 2,
};

export function isValidMachineSize(value: unknown): value is SandboxMachineSize {
  return value === 's_1c2g' || value === 's_2c2g' || value === 'm_2c4g';
}

export function normalizeMachineSize(value: unknown): SandboxMachineSize {
  return isValidMachineSize(value) ? value : 's_1c2g';
}

export function isValidPlanId(value: unknown): value is SubscriptionPlanId {
  return value === 'free' || value === 'pro' || value === 'max';
}

export function normalizePlanId(value: unknown): SubscriptionPlanId {
  return isValidPlanId(value) ? value : 'free';
}

export function getSubscriptionPlan(planId: SubscriptionPlanId): SubscriptionPlanSpec {
  const spec = SUBSCRIPTION_PLANS[planId];
  return {
    ...spec,
    allowedMachineSizes: [...spec.allowedMachineSizes],
  };
}

export interface FreeBetaPlanOverride {
  includedComputeMinutes: number;
  machineSize: SandboxMachineSize;
}

export function resolveSubscriptionPlan(
  planId: SubscriptionPlanId,
  freeBeta?: FreeBetaPlanOverride,
): SubscriptionPlanSpec {
  if (planId === 'free' && freeBeta && freeBeta.includedComputeMinutes > 0) {
    return {
      id: 'free',
      name: 'Free Beta',
      priceUsdCents: 0,
      priceCnyCents: 0,
      annualMonthlyUsdCents: 0,
      annualMonthlyCnyCents: 0,
      includedComputeMinutes: Math.trunc(freeBeta.includedComputeMinutes),
      maxConcurrentSandboxes: 1,
      allowedMachineSizes: [freeBeta.machineSize],
      defaultMachineSize: freeBeta.machineSize,
      allowCloudSandbox: true,
      allowHandoff: true,
      allowBundleSync: true,
      sandboxDiskGb: 10,
      bundleStorageGb: 2,
      maxSyncedCredentials: 50,
    };
  }
  return getSubscriptionPlan(planId);
}

export function getMachineSpec(machineSize: SandboxMachineSize): SandboxMachineSpec {
  return { ...SANDBOX_MACHINE_SPECS[machineSize] };
}

export function listPublicPlans(): SubscriptionPlanSpec[] {
  return SUBSCRIPTION_PLAN_IDS.map((id) => getSubscriptionPlan(id));
}

export function listMachineSpecs(): SandboxMachineSpec[] {
  return SANDBOX_MACHINE_SIZES.map((id) => getMachineSpec(id));
}

export function computeSandboxNormalizedMinutes(
  durationSeconds: number,
  machineSize: SandboxMachineSize,
): number {
  if (!Number.isFinite(durationSeconds) || durationSeconds <= 0) {
    return 0;
  }
  const spec = SANDBOX_MACHINE_SPECS[machineSize];
  return Math.ceil(durationSeconds / 60) * spec.minuteMultiplier;
}

export function computeOverageCostCents(overageNormalizedMinutes: number, currency: string): number {
  if (!Number.isFinite(overageNormalizedMinutes) || overageNormalizedMinutes <= 0) {
    return 0;
  }
  const unitRateCentsPerHour =
    currency.trim().toUpperCase() === 'CNY'
      ? SANDBOX_MACHINE_SPECS.s_1c2g.overageCnyCentsPerHour
      : SANDBOX_MACHINE_SPECS.s_1c2g.overageUsdCentsPerHour;
  return Math.ceil((overageNormalizedMinutes * unitRateCentsPerHour) / 60);
}

export function computeOverageDeltaCents(
  prevOverageMinutes: number,
  additionalOverageMinutes: number,
  prevBilledCents: number,
  currency: string,
): {
  nextOverageMinutes: number;
  targetCumulativeCents: number;
  deltaCents: number;
} {
  const safePrevMinutes =
    Number.isFinite(prevOverageMinutes) && prevOverageMinutes > 0
      ? Math.trunc(prevOverageMinutes)
      : 0;
  const safeAdditional =
    Number.isFinite(additionalOverageMinutes) && additionalOverageMinutes > 0
      ? Math.trunc(additionalOverageMinutes)
      : 0;
  const safePrevBilled =
    Number.isFinite(prevBilledCents) && prevBilledCents > 0 ? Math.trunc(prevBilledCents) : 0;
  const nextOverageMinutes = safePrevMinutes + safeAdditional;
  const targetCumulativeCents = computeOverageCostCents(nextOverageMinutes, currency);
  const deltaCents = Math.max(0, targetCumulativeCents - safePrevBilled);
  return {
    nextOverageMinutes,
    targetCumulativeCents,
    deltaCents,
  };
}
