// Motion Tokens and Reusable Animated Components for Honeynet SOC

export const motionTokens = {
  duration: {
    micro: 0.12,       // 100-150ms: button clicks, toggles, badges
    hover: 0.18,       // 150-200ms: nav hover, card hover, table rows
    component: 0.25,   // 200-300ms: accordion, dropdowns, filters
    page: 0.3,         // 250-350ms: tab transitions, view change
    modal: 0.24,       // 200-300ms: dialogs, drawer sliding
  },
  ease: {
    standard: [0.16, 1, 0.3, 1] as const,     // smooth decelerate
    productive: [0.2, 0, 0, 1] as const,      // fast snappy UI response
    expressive: [0.34, 1.56, 0.64, 1] as const, // subtle bounce/spring
  },
  stagger: {
    fast: 0.03,        // 30ms: lists, table rows
    medium: 0.05,      // 50ms: dashboard cards, kpis
  }
};

export const pageVariants = {
  initial: { opacity: 0, y: 6 },
  animate: {
    opacity: 1,
    y: 0,
    transition: {
      duration: motionTokens.duration.page,
      ease: motionTokens.ease.standard,
    }
  },
  exit: {
    opacity: 0,
    y: -4,
    transition: {
      duration: 0.15,
      ease: motionTokens.ease.productive,
    }
  }
};

export const containerStagger = {
  initial: {},
  animate: {
    transition: {
      staggerChildren: motionTokens.stagger.medium,
    }
  }
};

export const itemFadeUp = {
  initial: { opacity: 0, y: 8 },
  animate: {
    opacity: 1,
    y: 0,
    transition: {
      duration: motionTokens.duration.component,
      ease: motionTokens.ease.standard,
    }
  }
};
