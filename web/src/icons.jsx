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
}

export const Icon = ({ name, size = 18 }) => (
  <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={PATHS[name]} />
  </svg>
)
