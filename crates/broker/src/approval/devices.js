// warden approval UI: enrolling a phone on the page of approver devices, by the code that the
// phone shows and the passkey. Part of /static/warden.js, whose helpers it uses.
'use strict';

(() => {
  const { busy, getAssertion, post } = window.wardenParts;

  const setupDevices = () => {
    const find = document.getElementById('find-device');
    if (!find) return;
    const code = document.getElementById('device-code');
    const dialog = document.getElementById('confirm-device');
    const confirm = document.getElementById('enroll-with-passkey');
    const said = dialog.querySelector('.result');
    const result = document.getElementById('enroll-result');
    let begun = null;

    /** Next to the code: the page's own result is below every phone in the list. */
    const refuse = (message) => {
      result.textContent = message;
      result.classList.toggle('err', message !== '');
    };

    /** A ceremony serves once, so after a failure the owner goes on from the code. */
    const again = (message) => {
      begun = null;
      dialog.close();
      refuse(message);
    };

    find.addEventListener('click', async () => {
      busy([find], true);
      refuse('');
      try {
        begun = await post('/devices/enrol/begin', { code: code.value });
        document.getElementById('device-app').textContent = begun.app;
        document.getElementById('device-label').textContent = begun.label;
        said.textContent = '';
        dialog.showModal();
        dialog.querySelector('form[method="dialog"] button').focus();
      } catch (error) {
        refuse(error.message);
      }
      busy([find], false);
    });
    code.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !find.disabled) find.click();
    });

    confirm.addEventListener('click', async () => {
      if (!begun) return;
      const buttons = [...dialog.querySelectorAll('button')];
      busy(buttons, true);
      try {
        const credential = await getAssertion(begun.options);
        const done = await post('/devices/enrol/finish', { ceremony: begun.ceremony, credential });
        said.textContent = done.message;
        window.location.reload();
      } catch (error) {
        again(error.message);
        busy(buttons, false);
      }
    });
  };

  document.addEventListener('DOMContentLoaded', setupDevices);
})();
