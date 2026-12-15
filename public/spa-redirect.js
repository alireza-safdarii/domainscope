(function () {
  var redirect = sessionStorage.getItem('domainscope_spa_redirect');
  if (redirect) {
    sessionStorage.removeItem('domainscope_spa_redirect');
    if (redirect.startsWith('/') && !redirect.startsWith('//')) {
      window.history.replaceState(null, '', redirect);
    }
  }
})();
