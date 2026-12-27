// Centralized Motion Design Tokens for Honeynet V4

export const MOTION_TIMING = {
  instantMs: 80,
  buttonHoverMs: 150,
  buttonReleaseMs: 220,
  navTransitionMs: 250,
  tooltipMs: 160,
  dropdownMs: 220,
  tabMs: 280,
  panelMs: 350,
  contentRevealMs: 500,
  sectionMs: 650,
  cameraMs: 1000,
  assemblyMs: 1400,
} as const;

export const MOTION_EASING = {
  entrance: [0.16, 1, 0.3, 1] as const,
  interaction: [0.2, 0, 0, 1] as const,
  exit: [0.4, 0, 1, 1] as const,
} as const;

export const MOTION_SPRING = {
  type: 'spring' as const,
  stiffness: 280,
  damping: 28,
  mass: 0.8,
} as const;
