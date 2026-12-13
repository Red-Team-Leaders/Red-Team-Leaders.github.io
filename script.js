(function () {
  // Mobile menu
  var toggle = document.querySelector('.menu-toggle');
  var nav = document.getElementById('site-nav');
  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var open = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.textContent = open ? 'Close' : 'Menu';
    });
    nav.addEventListener('click', function (e) {
      if (e.target.tagName === 'A' && nav.classList.contains('open')) {
        nav.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
        toggle.textContent = 'Menu';
      }
    });
  }

  // Preselect service when coming from a service link
  var select = document.getElementById('cf-service');
  document.querySelectorAll('[data-service]').forEach(function (link) {
    link.addEventListener('click', function () {
      if (!select) return;
      select.value = link.dataset.service === 'agents'
        ? 'Custom Security AI Agents'
        : 'AI-Powered Penetration Testing';
    });
  });

  // Contact form opens the visitor's email client
  var form = document.getElementById('contactForm');
  var errorBox = document.getElementById('formError');
  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var name = form.name.value.trim();
      var email = form.email.value.trim();
      var service = form.service.value;
      var message = form.message.value.trim();

      var missing = [];
      if (!name) missing.push('name');
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) missing.push('a valid work email');
      if (!message) missing.push('scope and context');
      if (missing.length) {
        errorBox.textContent = 'Add ' + missing.join(', ') + ' to continue.';
        errorBox.hidden = false;
        return;
      }
      errorBox.hidden = true;

      var subject = encodeURIComponent(service + ' | ' + name);
      var body = encodeURIComponent(
        'Name: ' + name + '\nEmail: ' + email + '\nService: ' + service + '\n\n' + message
      );
      window.location.href = 'mailto:services@redteamleaders.com?subject=' + subject + '&body=' + body;
    });
  }

  var year = document.getElementById('year');
  if (year) year.textContent = new Date().getFullYear();
})();
