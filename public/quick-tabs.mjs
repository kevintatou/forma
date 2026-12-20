// The e-ID playground lives inside the "3. Sign in" quickstart tab. A
// direct link to #playground (including the browser CI check) must see
// it immediately, without an extra click selecting the tab first.
const run = document.getElementById('quick-run');
if (run) {
  const selectIfPlayground = () => {
    if (location.hash === '#playground') run.checked = true;
  };
  selectIfPlayground();
  window.addEventListener('hashchange', selectIfPlayground);
}
