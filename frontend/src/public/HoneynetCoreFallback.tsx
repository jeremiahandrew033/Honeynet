import React from 'react';

interface HoneynetCoreFallbackProps {
  activeStage?: number; // 0 = assembled, 1..4 = exploded stages
  reason?: string;
}

const LAYERS = [
  { id: '01', name: 'Outer Housing', detail: 'Machined graphite chassis & hex vents', y: 0 },
  { id: '02', name: 'Protective Enclosure', detail: 'Smoked optical shield', y: 1 },
  { id: '03', name: 'Honeycomb Sensor Array', detail: '37 hexagonal telemetry cells', y: 2 },
  { id: '04', name: 'Processing Core', detail: 'Rules + Random Forest + Local AI', y: 3 },
  { id: '05', name: 'Base Assembly', detail: 'Isolated hardware foundation', y: 4 },
];

export const HoneynetCoreFallback: React.FC<HoneynetCoreFallbackProps> = ({ activeStage = 0, reason }) => {
  const spread = activeStage > 0 ? 14 : 4;
  return (
    <div className="hn-core-fallback" role="img" aria-label="Conceptual architectural diagram of the five-layer Honeynet Core">
      <svg viewBox="0 0 480 420" className="hn-fallback-svg" fill="none">
        <defs>
          <linearGradient id="hn-v4-metal" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#262626" />
            <stop offset="50%" stopColor="#141414" />
            <stop offset="100%" stopColor="#0C0C0C" />
          </linearGradient>
          <linearGradient id="hn-v4-amber" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#FFBE55" />
            <stop offset="100%" stopColor="#D96900" />
          </linearGradient>
        </defs>
        {LAYERS.map((layer, idx) => {
          const cy = 96 + idx * (36 + spread);
          const highlighted =
            (activeStage === 1 && idx === 0) ||
            (activeStage === 2 && (idx === 1 || idx === 2)) ||
            (activeStage === 3 && idx === 3) ||
            (activeStage === 4 && idx === 4);
          return (
            <g key={layer.id} transform={`translate(240 ${cy})`}>
              <polygon
                points="0,-34 88,-16 88,16 0,34 -88,16 -88,-16"
                fill={idx === 1 ? 'rgba(23,23,23,0.55)' : 'url(#hn-v4-metal)'}
                stroke={highlighted || idx === 3 ? '#FF9D00' : idx === 1 ? '#45D9E8' : '#333333'}
                strokeWidth={highlighted || idx === 3 ? 1.8 : 1.1}
              />
              {idx === 2 && (
                <g fill="#FF9D00" opacity="0.8">
                  <circle cx="-32" cy="0" r="2.6" />
                  <circle cx="0" cy="-6" r="2.6" />
                  <circle cx="32" cy="0" r="2.6" />
                  <circle cx="-16" cy="7" r="2.2" fill="#45D9E8" />
                  <circle cx="16" cy="-7" r="2.2" fill="#45D9E8" />
                </g>
              )}
              {idx === 3 && (
                <polygon
                  points="0,-16 40,-7 40,7 0,16 -40,7 -40,-7"
                  fill="url(#hn-v4-amber)"
                  fillOpacity="0.22"
                  stroke="#FFBE55"
                  strokeWidth="1.2"
                />
              )}
              <text
                x="108"
                y="4"
                fill={highlighted ? '#F2F1ED' : '#A3A3A3'}
                fontSize="11"
                fontFamily="ui-monospace, monospace"
              >
                {layer.id} · {layer.name}
              </text>
            </g>
          );
        })}
      </svg>
      {reason && <p className="hn-fallback-note">{reason}</p>}
    </div>
  );
};
