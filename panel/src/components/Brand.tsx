import { Box, Typography } from '@mui/material';
import { GOLD_GRADIENT } from '../theme';

export function BrandMark({ size = 32 }: { size?: number }) {
  return (
    <Box
      sx={{
        width: size,
        height: size,
        borderRadius: '30%',
        background: GOLD_GRADIENT,
        display: 'grid',
        placeItems: 'center',
        boxShadow: '0 6px 18px rgba(244,197,66,.35)',
        flexShrink: 0,
      }}
    >
      <svg width={size * 0.6} height={size * 0.6} viewBox="0 0 24 24" fill="none">
        {/* shield + bolt: secure + fast */}
        <path d="M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5l8-3z" fill="#1a1205" opacity="0.92" />
        <path d="M13 7l-5 7h3l-1 5 5-7h-3l1-5z" fill="#ffd968" />
      </svg>
    </Box>
  );
}

export function BrandWordmark({ collapsed = false }: { collapsed?: boolean }) {
  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
      <BrandMark size={34} />
      {!collapsed && (
        <Box sx={{ lineHeight: 1 }}>
          <Typography
            sx={{
              fontWeight: 800,
              fontSize: '1.02rem',
              background: GOLD_GRADIENT,
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
              letterSpacing: '-0.01em',
            }}
          >
            Arch-GPT VPN
          </Typography>
          <Typography sx={{ fontSize: '.62rem', color: 'text.secondary', letterSpacing: '.18em' }}>
            SECURE · FAST · QUANTUM
          </Typography>
        </Box>
      )}
    </Box>
  );
}
