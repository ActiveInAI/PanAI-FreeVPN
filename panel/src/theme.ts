import { createTheme, alpha } from '@mui/material/styles';

// PanAI-FreeVPN brand: gold accent on a deep modern dark canvas
const GOLD = '#f4c542';
const GOLD_2 = '#ffd968';

export const panaiTheme = createTheme({
  palette: {
    mode: 'dark',
    primary: { main: GOLD, light: GOLD_2, dark: '#d4a72a', contrastText: '#1a1205' },
    secondary: { main: '#7c9cff' },
    success: { main: '#3ddc97' },
    warning: { main: '#ffb347' },
    error: { main: '#ff5c7c' },
    background: { default: '#0b0e13', paper: '#141922' },
    text: { primary: '#e7ecf3', secondary: '#9aa6b4' },
    divider: alpha('#ffffff', 0.08),
  },
  shape: { borderRadius: 16 },
  typography: {
    fontFamily: 'Inter, -apple-system, "Segoe UI", system-ui, sans-serif',
    h4: { fontWeight: 800, letterSpacing: '-0.02em' },
    h5: { fontWeight: 700 },
    h6: { fontWeight: 700 },
    button: { fontWeight: 600, textTransform: 'none' },
    subtitle2: { fontWeight: 600 },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          background:
            'radial-gradient(1200px 600px at 85% -10%, rgba(244,197,66,.10), transparent), #0b0e13',
          scrollbarColor: `${alpha(GOLD, 0.45)} transparent`,
        },
        '::-webkit-scrollbar': { width: 10, height: 10 },
        '::-webkit-scrollbar-thumb': { background: alpha(GOLD, 0.4), borderRadius: 8 },
      },
    },
    MuiPaper: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          border: `1px solid ${alpha('#fff', 0.08)}`,
          backgroundColor: alpha('#fff', 0.03),
          backdropFilter: 'blur(8px)',
        },
      },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 18,
          boxShadow: '0 8px 30px rgba(0,0,0,.18)',
          transition: 'transform .2s ease, border-color .2s ease',
          '&:hover': { transform: 'translateY(-3px)', borderColor: alpha(GOLD, 0.4) },
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: ({ ownerState }: { ownerState: { variant?: string; color?: string } }) => ({
          borderRadius: 12,
          ...(ownerState.variant === 'contained' &&
            ownerState.color === 'primary' && {
              background: `linear-gradient(135deg, ${GOLD} 0%, #ffb347 100%)`,
              color: '#1a1205',
              boxShadow: `0 6px 18px ${alpha(GOLD, 0.3)}`,
              '&:hover': { filter: 'brightness(1.06)' },
            }),
        }),
      },
    },
    MuiAppBar: {
      styleOverrides: {
        root: {
          background: alpha('#141922', 0.72),
          backdropFilter: 'blur(14px)',
          borderBottom: `1px solid ${alpha('#fff', 0.08)}`,
          boxShadow: 'none',
        },
      },
    },
    MuiDrawer: {
      styleOverrides: {
        paper: {
          background: 'linear-gradient(180deg,#11161d 0%,#0c1014 100%)',
          borderRight: `1px solid ${alpha('#fff', 0.08)}`,
        },
      },
    },
    MuiChip: { styleOverrides: { root: { borderRadius: 8, fontWeight: 600 } } },
  },
});

export const GOLD_GRADIENT = `linear-gradient(135deg, ${GOLD} 0%, #ffb347 100%)`;
