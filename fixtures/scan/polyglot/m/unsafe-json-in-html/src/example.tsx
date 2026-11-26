<div dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />
return <script dangerouslySetInnerHTML={{ __html: 'window.__DATA__ = ' + JSON.stringify(state) }} />
const html = '<script>window.X = ' + JSON.stringify(payload) + '</script>'
return (
  <script>
    {'window.STATE = ' + JSON.stringify(state)}
  </script>
)
const json = JSON.stringify(props);
return <div dangerouslySetInnerHTML={{ __html: json }} />
import { safeJsonStringify } from './util';
const payload = JSON.stringify(state);
return <script dangerouslySetInnerHTML={{ __html: 'window.X = ' + payload }} />