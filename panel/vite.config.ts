import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 分包依据是"什么时候会变",不是"体积多大":
// 面板代码几乎每次改动都变,而 React / MUI / DataGrid / 图表 一个季度也未必动一次。
// 混在一个 1.2MB 的包里,改一行文案就让所有人重新下载全部依赖 ——
// 面板是从境外节点经 HTTPS 取的,那一下不是小事。
//
// 不按页面拆:面板是运维时打开的工具,进来就要点好几个页面,
// 懒加载只会把一次等待拆成好几次。这里要的是**缓存命中**,不是首屏字节数。
export default defineConfig({
  base: './',
  plugins: [react()],
  build: {
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return
          // 顺序有讲究:先把 MUI 的公共底座(material/system/utils/emotion)归位,
          // 再分 DataGrid。反过来写的话,DataGrid 与首屏共用的那些内部模块会被
          // 归进 datagrid 块,于是 index 静态 import 它 —— 懒加载就白做了,
          // index.html 照样 modulepreload 那 734KB。
          if (id.includes('@mui/material') || id.includes('@mui/system') ||
              id.includes('@mui/utils') || id.includes('@mui/base') ||
              id.includes('@mui/icons-material') || id.includes('@mui/private-theming') ||
              id.includes('@mui/styled-engine') || id.includes('@emotion/')) return 'vendor-mui'
          // DataGrid 故意**不**单独命名分块:命名会让它进入首屏的 modulepreload,
          // 懒加载就白做了。不命名则由打包器把它并进 Users 的异步块 ——
          // 只有真的打开用户管理页时才下载那 734KB。
          if (id.includes('@mui/x-data-grid')) return
          if (id.includes('@mui/x-charts') || id.includes('d3-')) return 'vendor-charts'
          if (id.includes('react-router') || id.includes('/react-dom/') ||
              id.includes('/react/') || id.includes('scheduler')) return 'vendor-react'
          if (id.includes('@tanstack')) return 'vendor-query'
          if (id.includes('qrcode') || id.includes('axios')) return 'vendor-util'
        },
      },
    },
  },
})
