import { createApp } from 'vue'
import './styles.css'
import App from './App.vue'
import { initWasm } from './wasmClient'

initWasm()
  .then(() => {
    createApp(App).mount('#app')
  })
  .catch((err) => {
    const el = document.getElementById('app')
    if (el) {
      el.innerHTML = `<div style="padding:24px;color:#b91c1c;font-family:sans-serif">
        <h3>WASM 初始化失败</h3>
        <pre>${String(err)}</pre>
      </div>`
    }
  })
