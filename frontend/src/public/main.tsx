import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { MotionConfig } from 'motion/react';
import { LandingPage } from './LandingPage';
import './tailwind.generated.css';
import './landing.css';

createRoot(document.getElementById('root')!).render(<StrictMode><MotionConfig reducedMotion="user"><LandingPage/></MotionConfig></StrictMode>);
