// PROJECT BLACKGRID — Centralized Motion Architecture & Physics Tokens
export const motionTokens = {
  duration: {
    instant: 0.08,
    micro: 0.14,
    hover: 0.18,
    component: 0.26,
    page: 0.32,
    drawer: 0.28,
    modal: 0.24,
    cinematic: 0.65,
  },
  spring: {
    snappy: { type: 'spring', stiffness: 420, damping: 32 } as const,
    bouncy: { type: 'spring', stiffness: 360, damping: 24 } as const,
    gentle: { type: 'spring', stiffness: 240, damping: 28 } as const,
    stiff: { type: 'spring', stiffness: 520, damping: 36 } as const,
  },
  ease: {
    standard: [0.16, 1, 0.3, 1] as const,
    productive: [0.2, 0, 0, 1] as const,
    expressive: [0.34, 1.56, 0.64, 1] as const,
  },
  stagger: {
    ultraFast: 0.02,
    fast: 0.04,
    medium: 0.06,
  },
};

export const pageVariants = {
  initial: { opacity: 0, y: 6 },
  animate: {
    opacity: 1,
    y: 0,
    transition: {
      duration: motionTokens.duration.page,
      ease: motionTokens.ease.standard,
    },
  },
  exit: {
    opacity: 0,
    y: -4,
    transition: {
      duration: 0.15,
      ease: motionTokens.ease.productive,
    },
  },
};

export const hudAssembleVariants = {
  initial: { opacity: 0, scale: 0.985, y: 8 },
  animate: {
    opacity: 1,
    scale: 1,
    y: 0,
    transition: {
      duration: motionTokens.duration.component,
      ease: motionTokens.ease.standard,
    },
  },
};

export const containerStagger = {
  initial: {},
  animate: {
    transition: {
      staggerChildren: motionTokens.stagger.fast,
    },
  },
};

export const itemFadeUp = {
  initial: { opacity: 0, y: 10 },
  animate: {
    opacity: 1,
    y: 0,
    transition: {
      duration: motionTokens.duration.component,
      ease: motionTokens.ease.standard,
    },
  },
};
