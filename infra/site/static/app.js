// Northwind Customer Portal. Marks the page that is open in the menu.
for (const link of document.querySelectorAll('header nav a')) {
  if (link.getAttribute('href') === window.location.pathname) link.setAttribute('aria-current', 'page')
}
