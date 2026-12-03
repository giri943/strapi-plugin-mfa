// Playground only: a local SMTP server that prints every email instead of delivering it.
const { SMTPServer } = require('smtp-server');
const { simpleParser } = require('mailparser');

const PORT = Number(process.env.MAIL_CATCHER_PORT || 2525);

const server = new SMTPServer({
  authOptional: true,
  disabledCommands: ['STARTTLS'],
  onData(stream, _session, callback) {
    simpleParser(stream)
      .then((mail) => {
        console.log('\n────────── email received ──────────');
        console.log(`To:      ${mail.to?.text}`);
        console.log(`Subject: ${mail.subject}`);
        console.log(mail.text?.trim());
        callback();
      })
      .catch(callback);
  },
});

server.listen(PORT, '127.0.0.1', () => console.log(`Mail catcher listening on 127.0.0.1:${PORT}`));
