import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/inter'
import App from './app'
import './styles.css'
import './app.css'

const container = document.getElementById('root')
if (!container) {
  throw new Error('root container not found')
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
