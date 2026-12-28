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
    const cancel = dialog.querySelector('form[method="dialog"] button');
    const said = dialog.querySelector('.result');
    const result = document.getElementById('enroll-result');
    let begun = null;

    /** Next to the code: the page's own result is below every phone in the list. */
    const refuse = (message) => {
      result.textContent = message;
      result.classList.add('err');
      code.focus();
      result.scrollIntoView({ block: 'nearest' });
    };

    /** In the dialog, whose last lines a small screen shows only once they are scrolled to. */
    const answer = (message, refused) => {
      said.textContent = message;
      said.classList.toggle('err', refused);
      if (refused) {
        // A ceremony serves once, so all that is left here is to close.
        busy([cancel], false);
        cancel.focus();
      }
      said.scrollIntoView({ block: 'nearest' });
    };

    find.addEventListener('click', async () => {
      busy([find], true);
      result.textContent = '';
      try {
        begun = await post('/devices/enrol/begin', { code: code.value });
        document.getElementById('device-app').textContent = begun.app;
        document.getElementById('device-label').textContent = begun.label;
        said.textContent = '';
        busy([confirm, cancel], false);
        dialog.showModal();
        cancel.focus();
      } catch (error) {
        refuse(error.message);
      }
      busy([find], false);
    });
    code.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !find.disabled) find.click();
    });
    // However it closes, the owner goes on from the code.
    dialog.addEventListener('close', () => code.focus());

    confirm.addEventListener('click', async () => {
      const { ceremony, options } = begun;
      busy([confirm, cancel], true);
      let credential;
      try {
        credential = await getAssertion(options);
      } catch (error) {
        dialog.close();
        refuse(error.message);
        return;
      }
      try {
        const done = await post('/devices/enrol/finish', { ceremony, credential });
        answer(done.message, false);
        window.location.reload();
      } catch (error) {
        if (dialog.open) answer(error.message, true);
        else refuse(error.message);
      }
    });
  };

  document.addEventListener('DOMContentLoaded', setupDevices);
})();
