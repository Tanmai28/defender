// One set of line icons, drawn on a 24 by 24 grid.
const PATHS = {
  home: 'M4 11l8-7 8 7v9h-5v-6H9v6H4z',
  attack: 'M12 3l9 17H3zM12 10v4M12 17v.5',
  case: 'M4 6h6l2 2h8v11H4zM8 13h8',
  identify: 'M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l5 5',
  monitor: 'M3 12h4l3-7 4 14 3-7h4',
  detect: 'M12 4a8 8 0 100 16 8 8 0 000-16zM12 9a3 3 0 100 6 3 3 0 000-6zM12 1v4M12 19v4M1 12h4M19 12h4',
  protect: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  heal: 'M20 11a8 8 0 00-14-4L4 9M4 4v5h5M4 13a8 8 0 0014 4l2-2M20 20v-5h-5',
  manage: 'M7 5H5v16h14V5h-2M9 3h6v4H9zM9 12h6M9 16h4',
  factory: 'M12 4v16M4 12h16M4 4h16v16H4z',
  agents: 'M9 5a3.5 3.5 0 100 7 3.5 3.5 0 000-7zM3 20c0-3.5 2.5-5.5 6-5.5s6 2 6 5.5M16 5.5a3 3 0 010 6M17.5 14.5c2.200.6 3.500 2.500 3.500 5.500',
  data: 'M12 4c4.400 0 8 1.300 8 3s-3.600 3-8 3-8-1.300-8-3 3.600-3 8-3zM4 7v10c0 1.700 3.600 3 8 3s8-1.300 8-3V7M4 12c0 1.700 3.600 3 8 3s8-1.300 8-3',
  bell: 'M6 16V10a6 6 0 1112 0v6l2 2H4zM10 21h4',
  lock: 'M6 11h12v9H6zM9 11V8a3 3 0 016 0v3',
  check: 'M5 13l4 4L19 7',
  cross: 'M6 6l12 12M18 6L6 18',
  server: 'M4 5h16v6H4zM4 13h16v6H4zM8 8v.1M8 16v.1',
  gem: 'M7 5h10l4 5-9 10L3 10zM3 10h18',
  theme: 'M12 4a8 8 0 100 16zM12 4a8 8 0 010 16',
  orchestrate: 'M12 3a2.5 2.5 0 100 5 2.5 2.5 0 000-5zM12 8v8M5 16v-4h14v4M3 16h4v4H3zM10 16h4v4h-4zM17 16h4v4h-4z',
  next: 'M9 6l6 6-6 6',
  route: 'M6 21a2.500 2.500 0 100-5 2.500 2.500 0 000 5zM18 8a2.500 2.500 0 100-5 2.500 2.500 0 000 5zM8.500 18.500H13a5 5 0 005-5V8',
  funnel: 'M3 5h18l-7 8v6l-4 2v-8z',
  user: 'M12 4a4 4 0 100 8 4 4 0 000-8zM4 21c0-4 3.500-6 8-6s8 2 8 6',
  resilience: 'M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5',
  score: 'M5 20V11M11 20V5M17 20v-7M2 20h20',
  power: 'M12 3v9M6.300 6.300a8 8 0 1011.400 0',
  undo: 'M9 7l-5 5 5 5M4 12h11a5 5 0 010 10h-2',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 9a3 3 0 100 6 3 3 0 000-6z',
  clock: 'M12 4a8 8 0 100 16 8 8 0 000-16zM12 8v4l3 2',
  predict: 'M12 2v4M12 18v4M2 12h4M18 12h4M12 8l3 4-3 4-3-4z',
  plug: 'M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4',
  window: 'M3 5h18v14H3zM3 9h18M6 7v.1M9 7v.1',
  coin: 'M12 4a8 8 0 100 16 8 8 0 000-16zM14.500 9.500c-.5-1-1.400-1.500-2.500-1.500-1.500 0-2.500.8-2.500 2s1 1.700 2.500 2 2.500.8 2.500 2-1 2-2.500 2c-1.100 0-2-.5-2.500-1.500M12 6.500V8M12 16v1.500',
  command: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z',
}

export const Icon = ({ name, size = 18 }) => (
  <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={PATHS[name]} />
  </svg>
)
