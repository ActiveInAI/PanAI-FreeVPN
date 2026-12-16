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
  shape: { borderRadius: 10 },
  typography: {
    fontFamily: 'Inter, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif',
    h6: { fontSize: '1.06rem', fontWeight: 700 },
    h4: { fontWeight: 800, letterSpacing: '-0.02em' },
    h5: { fontWeight: 700 },
    button: { fontWeight: 600, textTransform: 'none' },
    subtitle2: { fontWeight: 600 },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          background:
            'radial-gradient(1200px 600px at 85% -10%, rgba(244,197,66,.045), transparent), #0b0e13',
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
          backgroundColor: '#151a22',
        },
      },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 14,
          boxShadow: '0 3px 12px rgba(0,0,0,.12)',
          backgroundColor: '#121820',
          minWidth: 0,
        },
      },
    },
    MuiCardContent: { styleOverrides: { root: {
      '&:last-child': { paddingBottom: 16 },
      '&:has(> table)': { overflowX: 'auto' },
    } } },
    MuiTableCell: { styleOverrides: {
      head: { backgroundColor: '#1a212c', color: '#b7c4d5', fontWeight: 600, whiteSpace: 'nowrap' },
      root: { borderColor: alpha('#fff', .08), fontVariantNumeric: 'tabular-nums' },
      sizeSmall: { padding: '10px 12px', '@media (max-width: 900px)': { padding: '9px 10px' } },
    } },
    MuiAlert: { styleOverrides: { root: { borderRadius: 10 }, message: { overflowWrap: 'anywhere' } } },
    MuiTablePagination: { styleOverrides: { toolbar: { flexWrap: 'wrap', rowGap: 4 } } },
    MuiStack: { defaultProps: { useFlexGap: true } },
    MuiButton: {
      styleOverrides: {
        root: ({ ownerState }: { ownerState: { variant?: string; color?: string } }) => ({
          borderRadius: 9,
          ...(ownerState.variant === 'contained' &&
            ownerState.color === 'primary' && {
              background: `linear-gradient(135deg, ${GOLD} 0%, #ffb347 100%)`,
              color: '#1a1205',
              boxShadow: 'none',
              '&.Mui-disabled': { background: alpha('#fff', .08), color: alpha('#fff', .42) },
              '&:hover': { filter: 'brightness(1.06)' },
            }),
        }),
      },
    },
    MuiAppBar: {
      styleOverrides: {
        root: {
          background: alpha('#10151d', 0.95),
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
