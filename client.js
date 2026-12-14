/**
 * Browser half of the SSH servers bundle.
 *
 * Three contributions, one authority (the Host endpoint):
 *
 * 1. A left-sidebar panel row ("SSH servers") and the page it opens: groups,
 *    hosts, connection tests, and copy-to-clipboard of a server name.
 * 2. A compact button in the composer tool row (next to the shell's own "+")
 *    that opens a server picker; choosing a server inserts its name at the
 *    caret of the draft.
 * 3. The picker itself, registered in the composer's floating overlay seat so
 *    it can sit above the composer card without being clipped.
 *
 * The page reads configuration and secret *presence* only, submits secrets one
 * way, and never receives a stored password or key back.
 */

window.__ModuleLoader__.load({
  id: '@local/dsh-ssh-servers',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useCallback, useEffect, useMemo, useRef, useState } = React

    /* The values below restate `shared.js`; the browser bundle cannot import a
       Host module. Keep them in sync. */
    const PANEL_ID = 'ssh-servers'
    const NS = 'ssh-servers'
    const API_ROUTE = 'ssh-servers/api'

    // Load beacon: proves to the Host log whether this bundle evaluated at all.
    reportClient('loaded', 'bundle evaluated')

    const en = {
      'panel.label': 'SSH servers',
      'page.title': 'SSH servers',
      'page.lede': 'Servers listed here are reachable by the agent through the ssh_exec tool. Passwords and keys stay on this machine and are never shown to the model.',
      'page.add': 'Add server',
      'page.refresh': 'Refresh',
      'page.loading': 'Loading servers…',
      'page.error': 'Could not reach the plugin host.',
      'page.retry': 'Retry',
      'empty.title': 'No servers yet',
      'empty.body': 'Add a server with its address and credentials. The agent can then run commands on it by name, without ever seeing them.',
      'groups.all': 'All',
      'groups.none': 'Ungrouped',
      'groups.add': 'New group',
      'groups.namePlaceholder': 'Group name',
      'groups.empty': 'No servers in this group yet',
      'groups.save': 'Save',
      'groups.cancel': 'Cancel',
      'groups.rename': 'Rename group',
      'groups.delete': 'Delete group',
      'groups.confirmDelete': 'Delete this group? Its servers stay configured.',
      'groups.confirmYes': 'Delete',
      'groups.confirmNo': 'Cancel',
      'groups.created': 'Group created',
      'groups.renamed': 'Group renamed',
      'groups.deleted': 'Group deleted; its servers are now ungrouped',
      'host.edit': 'Edit',
      'host.delete': 'Delete',
      'host.test': 'Test',
      'host.testing': 'Testing…',
      'host.confirm': 'Delete this server?',
      'host.confirmYes': 'Delete',
      'host.confirmNo': 'Cancel',
      'host.auth.password': 'Password',
      'host.auth.key': 'Private key',
      'host.auth.agent': 'Local keys (SSH agent)',
      'host.auth.system': 'System SSH (like a terminal)',
      'host.pinned': 'Host key pinned',
      'host.never': 'Never tested',
      'host.copy': 'Copy server name',
      'host.copied': 'Copied',
      'host.copyFailed': 'Could not copy',
      'host.via': 'via {name}',
      'form.new': 'New server',
      'form.edit': 'Edit server',
      'form.name': 'Name',
      'form.name.hint': 'Shown in this list and used by the agent.',
      'form.host': 'Host',
      'form.port': 'Port',
      'form.user': 'User',
      'form.auth': 'Authentication',
      'form.auth.agent.hint': 'Uses the keys already on this computer — those ~/.ssh/config names, then ~/.ssh/id_ed25519, then a running SSH agent. Nothing to paste.',
      'form.auth.system.hint': 'Connects with your own ssh program, so ~/.ssh/config, IdentityFile and ProxyJump apply exactly as in a terminal.',
      'form.auth.probe.loading': 'Looking for local keys…',
      'form.auth.probe.files': 'Will offer: {value}',
      'form.auth.probe.none': 'No local key file and no SSH agent were found. Create a key with ssh-keygen, or start the SSH agent.',
      'form.auth.probe.agent': 'ssh-agent',
      'form.group': 'Group',
      'form.group.none': 'Ungrouped',
      'form.jump': 'Connect through',
      'form.jump.none': 'Direct connection',
      'form.jump.hint': 'Reach this server through another configured server.',
      'form.password': 'Password',
      'form.password.stored': 'A password is stored. Leave empty to keep it.',
      'form.key': 'Private key',
      'form.key.stored': 'A private key is stored. Leave empty to keep it.',
      'form.key.hint': 'Paste an OpenSSH or PEM private key. It is stored locally, never sent to the model.',
      'form.passphrase': 'Key passphrase',
      'form.publicKey': 'Public key (optional)',
      'form.publicKey.hint': 'Paste the public key line, e.g. ssh-ed25519 AAAA... user@host. It is stored locally and used by "Install key"; signing in with local keys does not need it.',
      'form.publicKey.stored': 'A public key is stored. Leave empty to keep it.',
      'form.publicKey.clearHint': 'Clear the field to remove the stored public key.',
      'form.publicKey.fingerprint': 'Fingerprint: {value}',
      'form.publicKey.installed': 'Installed on the server: {value}',
      'form.publicKey.copy': 'Copy public key',
      'form.publicKey.copied': 'Public key copied',
      'host.installKey': 'Install key',
      'host.installKey.title': 'Add this server public key to ~/.ssh/authorized_keys',
      'host.installKey.confirm': 'Connect with the current credentials and append the public key to ~/.ssh/authorized_keys?',
      'host.installKey.confirmYes': 'Install',
      'host.installKey.confirmNo': 'Cancel',
      'host.installKey.done': 'Public key installed',
      'host.installKey.present': 'The key was already on the server',
      'host.installKey.failed': 'The key could not be installed: {message}',
      'error.public-key-empty': 'The public key is empty.',
      'error.public-key-format': 'This is not an OpenSSH public key line. Expected e.g. ssh-ed25519 AAAA... comment.',
      'error.public-key-is-private': 'This is a private key. Paste the matching public key (ssh-ed25519 AAAA...).',
      'error.public-key-too-long': 'The public key is too long.',
      'error.public-key-required': 'This server has no public key stored yet.',
      'error.key-is-public': 'This is a public key: authentication needs the private key. Put the public key into its own field.',
      'form.note': 'Note',
      'form.note.hint': 'Optional. Included when the agent lists servers.',
      'form.save': 'Save',
      'form.saving': 'Saving…',
      'form.cancel': 'Cancel',
      'form.required': 'Name, host, and user are required.',
      'error.invalid-input': 'Check the address, port, and user name.',
      'error.duplicate-label': 'Another server already uses this name.',
      'error.password-required': 'A password is required for password authentication.',
      'error.key-required': 'A private key is required for key authentication.',
      'error.key-invalid': 'The private key could not be read. Check the key and its passphrase.',
      'error.unknown-host': 'That server no longer exists.',
      'error.unknown-group': 'That group no longer exists.',
      'error.write-failed': 'The server list could not be saved.',
      'error.too-many-hosts': 'Too many servers are stored.',
      'error.too-many-groups': 'Too many groups are stored.',
      'error.group-name-required': 'A group name is required.',
      'error.group-name-too-long': 'That group name is too long.',
      'error.group-duplicate': 'A group with that name already exists.',
      'error.jump-self': 'A server cannot be its own jump server.',
      'error.jump-missing': 'The jump server no longer exists.',
      'error.jump-cycle': 'The jump chain would loop back on itself.',
      'error.jump-too-deep': 'Too many jump servers are chained.',
      'notice.saved': 'Server saved',
      'notice.deleted': 'Server deleted',
      'composer.open': 'Servers',
      'composer.close': 'Close servers',
      'composer.clear': 'Clear search',
      'composer.search': 'Search servers…',
      'composer.empty': 'No servers match.',
      'menu.pickServer': 'Insert a server name',
      'menu.noServers': 'No servers are configured yet. Add them in the SSH servers panel.',
      'menu.insertDraft': 'Insert the draft as a blockquote',
      'menu.addFiles': 'Attach files',
      'menu.inserted': '{name} is in the message.',
      'menu.copied': 'Copied: {name}',
    }

    const ru = {
      'panel.label': 'SSH Серверы',
      'page.title': 'SSH Серверы',
      'page.lede': 'Серверы из этого списка доступны агенту через инструмент ssh_exec. Пароли и ключи остаются на этом компьютере и никогда не попадают в модель.',
      'page.add': 'Добавить сервер',
      'page.refresh': 'Обновить',
      'page.loading': 'Загрузка серверов…',
      'page.error': 'Не удалось связаться с хостом плагина.',
      'page.retry': 'Повторить',
      'empty.title': 'Пока нет серверов',
      'empty.body': 'Добавьте сервер с адресом и учётными данными. После этого агент сможет выполнять на нём команды по имени, не видя их.',
      'groups.all': 'Все',
      'groups.none': 'Без группы',
      'groups.add': 'Новая группа',
      'groups.namePlaceholder': 'Название группы',
      'groups.empty': 'В этой группе пока нет серверов',
      'groups.save': 'Сохранить',
      'groups.cancel': 'Отмена',
      'groups.rename': 'Переименовать группу',
      'groups.delete': 'Удалить группу',
      'groups.confirmDelete': 'Удалить группу? Серверы останутся настроенными.',
      'groups.confirmYes': 'Удалить',
      'groups.confirmNo': 'Отмена',
      'groups.created': 'Группа создана',
      'groups.renamed': 'Группа переименована',
      'groups.deleted': 'Группа удалена, её серверы теперь без группы',
      'host.edit': 'Изменить',
      'host.delete': 'Удалить',
      'host.test': 'Проверить',
      'host.testing': 'Проверка…',
      'host.confirm': 'Удалить этот сервер?',
      'host.confirmYes': 'Удалить',
      'host.confirmNo': 'Отмена',
      'host.auth.password': 'Пароль',
      'host.auth.key': 'Ключ',
      'host.auth.agent': 'Локальные ключи (агент)',
      'host.auth.system': 'Системный SSH (как в терминале)',
      'host.pinned': 'Ключ хоста закреплён',
      'host.never': 'Ещё не проверялся',
      'host.copy': 'Скопировать название',
      'host.copied': 'Скопировано',
      'host.copyFailed': 'Не удалось скопировать',
      'host.via': 'через {name}',
      'form.new': 'Новый сервер',
      'form.edit': 'Изменить сервер',
      'form.name': 'Название',
      'form.name.hint': 'Показывается в списке и используется агентом.',
      'form.host': 'Хост',
      'form.port': 'Порт',
      'form.user': 'Пользователь',
      'form.auth': 'Аутентификация',
      'form.auth.agent.hint': 'Берёт ключи, которые уже есть на этом компьютере: указанные в ~/.ssh/config, затем ~/.ssh/id_ed25519, затем запущенный SSH-агент. Вставлять ничего не нужно.',
      'form.auth.system.hint': 'Подключается вашей собственной программой ssh, поэтому ~/.ssh/config, IdentityFile и ProxyJump работают точно как в терминале.',
      'form.auth.probe.loading': 'Ищу локальные ключи…',
      'form.auth.probe.files': 'Будут предложены: {value}',
      'form.auth.probe.none': 'Не найдено ни файла ключа, ни SSH-агента. Создайте ключ через ssh-keygen или запустите агент.',
      'form.auth.probe.agent': 'ssh-agent',
      'form.group': 'Группа',
      'form.group.none': 'Без группы',
      'form.jump': 'Подключаться через',
      'form.jump.none': 'Напрямую',
      'form.jump.hint': 'Дойти до сервера через другой настроенный сервер.',
      'form.password': 'Пароль',
      'form.password.stored': 'Пароль сохранён. Оставьте пустым, чтобы не менять.',
      'form.key': 'Приватный ключ',
      'form.key.stored': 'Ключ сохранён. Оставьте пустым, чтобы не менять.',
      'form.key.hint': 'Вставьте ключ OpenSSH или PEM. Он хранится локально и не отправляется в модель.',
      'form.passphrase': 'Пароль ключа',
      'form.publicKey': 'Публичный ключ (необязательно)',
      'form.publicKey.hint': 'Вставьте строку публичного ключа, например ssh-ed25519 AAAA... user@host. Хранится локально и нужен для «Установить ключ»; для входа по локальным ключам он не требуется.',
      'form.publicKey.stored': 'Публичный ключ сохранён. Оставьте пустым, чтобы не менять.',
      'form.publicKey.clearHint': 'Очистите поле, чтобы удалить сохранённый публичный ключ.',
      'form.publicKey.fingerprint': 'Отпечаток: {value}',
      'form.publicKey.installed': 'Установлен на сервер: {value}',
      'form.publicKey.copy': 'Скопировать публичный ключ',
      'form.publicKey.copied': 'Публичный ключ скопирован',
      'host.installKey': 'Установить ключ',
      'host.installKey.title': 'Добавить публичный ключ сервера в ~/.ssh/authorized_keys',
      'host.installKey.confirm': 'Подключиться текущими данными и добавить публичный ключ в ~/.ssh/authorized_keys?',
      'host.installKey.confirmYes': 'Установить',
      'host.installKey.confirmNo': 'Отмена',
      'host.installKey.done': 'Публичный ключ установлен',
      'host.installKey.present': 'Ключ уже был на сервере',
      'host.installKey.failed': 'Не удалось установить ключ: {message}',
      'error.public-key-empty': 'Публичный ключ пуст.',
      'error.public-key-format': 'Это не строка публичного ключа OpenSSH. Ожидается, например: ssh-ed25519 AAAA... комментарий.',
      'error.public-key-is-private': 'Это приватный ключ. Вставьте соответствующий публичный (ssh-ed25519 AAAA...).',
      'error.public-key-too-long': 'Публичный ключ слишком длинный.',
      'error.public-key-required': 'У этого сервера ещё не сохранён публичный ключ.',
      'error.key-is-public': 'Это публичный ключ: для входа нужен приватный. Публичный укажите в отдельном поле.',
      'form.note': 'Заметка',
      'form.note.hint': 'Необязательно. Показывается агенту в списке серверов.',
      'form.save': 'Сохранить',
      'form.saving': 'Сохранение…',
      'form.cancel': 'Отмена',
      'form.required': 'Название, хост и пользователь обязательны.',
      'error.invalid-input': 'Проверьте адрес, порт и имя пользователя.',
      'error.duplicate-label': 'Сервер с таким названием уже есть.',
      'error.password-required': 'Для аутентификации по паролю нужен пароль.',
      'error.key-required': 'Для аутентификации по ключу нужен приватный ключ.',
      'error.key-invalid': 'Ключ не читается. Проверьте ключ и пароль к нему.',
      'error.unknown-host': 'Этот сервер уже удалён.',
      'error.unknown-group': 'Эта группа уже удалена.',
      'error.write-failed': 'Не удалось сохранить список серверов.',
      'error.too-many-hosts': 'Сохранено слишком много серверов.',
      'error.too-many-groups': 'Сохранено слишком много групп.',
      'error.group-name-required': 'Введите название группы.',
      'error.group-name-too-long': 'Слишком длинное название группы.',
      'error.group-duplicate': 'Группа с таким названием уже есть.',
      'error.jump-self': 'Сервер не может быть точкой входа сам для себя.',
      'error.jump-missing': 'Сервер-точка входа уже удалён.',
      'error.jump-cycle': 'Цепочка переходов замыкается сама на себя.',
      'error.jump-too-deep': 'Слишком длинная цепочка переходов.',
      'notice.saved': 'Сервер сохранён',
      'notice.deleted': 'Сервер удалён',
      'composer.open': 'Серверы',
      'composer.close': 'Закрыть серверы',
      'composer.clear': 'Очистить поиск',
      'composer.search': 'Поиск серверов…',
      'composer.empty': 'Нет подходящих серверов.',
      'menu.pickServer': 'Вставить название сервера',
      'menu.noServers': 'Серверы ещё не добавлены. Добавьте их в разделе «SSH Серверы».',
      'menu.insertDraft': 'Вставить черновик цитатой',
      'menu.addFiles': 'Прикрепить файлы',
      'menu.inserted': '{name} в сообщении.',
      'menu.copied': 'Скопировано: {name}',
    }

    /**
     * POST one action to the Host endpoint.
     * @param body - action payload.
     * @returns the parsed JSON result.
     */
    /**
     * Report one client-half phase to the Host, which appends it to a log the
     * agent can read. The renderer has no console the Host sees, so this is the
     * only way a load or apply failure becomes diagnosable.
     * @param phase - short phase name.
     * @param detail - error text or a note.
     */
    function reportClient(phase, detail) {
      try {
        void fetch(API_ROUTE, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ action: 'client-log', phase, detail: String(detail ?? '') }),
        }).catch(() => {})
      } catch {
        // Diagnostics are best effort and never change behaviour.
      }
    }

    async function callHost(body) {
      const response = await fetch(API_ROUTE, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify(body),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return await response.json()
    }

    /**
     * Localized text for one failure result.
     * @param t - namespace-bound translate.
     * @param result - endpoint failure.
     * @returns the copy to show.
     */
    function errorText(t, result) {
      const code = typeof result?.code === 'string' ? result.code : ''
      if (code !== '' && t(`error.${code}`) !== `error.${code}`) return t(`error.${code}`)
      return typeof result?.message === 'string' && result.message !== '' ? result.message : t('page.error')
    }

    /**
     * Format a stored ISO timestamp for the row's status line.
     * @param iso - stored timestamp.
     * @param locale - active locale id.
     * @returns the formatted time.
     */
    function formatTime(iso, locale) {
      const date = new Date(iso)
      if (Number.isNaN(date.getTime())) return ''
      try {
        return new Intl.DateTimeFormat(locale === 'ru' ? 'ru-RU' : 'en-GB', {
          dateStyle: 'short',
          timeStyle: 'short',
        }).format(date)
      } catch {
        return date.toISOString()
      }
    }

    /**
     * Join class names, skipping false values.
     * @param parts - class names.
     * @returns the class attribute value.
     */
    function cx(...parts) {
      return parts.filter(Boolean).join(' ')
    }

    /**
     * Copy text through the clipboard API, falling back to a hidden textarea
     * inside the caller's own element (never the document body).
     * @param text - text to copy.
     * @param container - element the fallback may temporarily host.
     * @returns whether a copy happened.
     */
    async function copyText(text, container) {
      try {
        if (navigator.clipboard !== undefined) {
          await navigator.clipboard.writeText(text)
          return true
        }
      } catch {
        // Permission or focus refusal: the fallback below may still work.
      }
      try {
        const area = document.createElement('textarea')
        area.value = text
        area.setAttribute('readonly', '')
        area.style.cssText = 'position:absolute;left:-9999px;top:0;width:1px;height:1px;opacity:0;'
        const host = container ?? document.body
        host.appendChild(area)
        area.select()
        const ok = document.execCommand('copy')
        area.remove()
        return ok === true
      } catch {
        return false
      }
    }

    /* ------------------------------------------------------- shared glyphs */

    /** Sidebar glyph: two stacked server racks. */
    function RackGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 24 24',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.6,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('rect', { x: 3, y: 4, width: 18, height: 6.5, rx: 2 }),
        h('rect', { x: 3, y: 13.5, width: 18, height: 6.5, rx: 2 }),
        h('path', { d: 'M6.6 7.25h.01M6.6 16.75h.01' }),
        h('path', { d: 'M10 7.25h6.4M10 16.75h6.4' }),
      )
    }

    /** Clipboard glyph. */
    function CopyGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 16 16',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.3,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('rect', { x: 5.2, y: 5.2, width: 7.6, height: 8.6, rx: 1.6 }),
        h('path', { d: 'M10.6 5.2V4.1A1.6 1.6 0 0 0 9 2.5H4.8A1.6 1.6 0 0 0 3.2 4.1V10a1.6 1.6 0 0 0 1.6 1.6h.6' }),
      )
    }

    /** Pencil glyph. */
    function PencilGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 16 16',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.3,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('path', { d: 'M10.9 2.6 13.4 5.1 5.6 12.9 2.6 13.4 3.1 10.4z' }),
      )
    }

    /** Small cross glyph. */
    function CrossGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 16 16',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.4,
        strokeLinecap: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('path', { d: 'M4 4l8 8M12 4l-8 8' }),
      )
    }

    /** Check glyph. */
    function CheckGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 16 16',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.5,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('path', { d: 'M3.6 8.4 6.6 11.4 12.4 4.8' }),
      )
    }

    /** Paperclip glyph. */
    function PaperclipGlyph({ size }) {
      return h('svg', {
        viewBox: '0 0 16 16',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.3,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        focusable: false,
        style: { display: 'block' },
      },
        h('path', { d: 'M10.4 4.2 5.2 9.4a2 2 0 0 0 2.8 2.8l5.6-5.6a3.2 3.2 0 0 0-4.5-4.5L3.7 7.5' }),
      )
    }


    function authLabel(t, auth) {
      if (auth === 'key') return t('host.auth.key')
      if (auth === 'agent') return t('host.auth.agent')
      if (auth === 'system') return t('host.auth.system')
      return t('host.auth.password')
    }

    /** Composer popup id: the tool-row button's id and the picker entry's id. */
    const COMPOSER_ID = 'ssh-servers'

    /**
     * Open state of the composer picker, one per Session.
     *
     * The button and the picker are two separate slot entries with no shared
     * element tree, so their state lives here, keyed by the composer's Session.
     */
    const pickerStores = new Map()

    /**
     * The picker store of one composer Session.
     * @param sessionId - the composer's Session id.
     * @returns the shared store.
     */
    function pickerStoreFor(sessionId) {
      const key = sessionId === undefined ? '(none)' : String(sessionId)
      let store = pickerStores.get(key)
      if (store === undefined) {
        const listeners = new Set()
        // The snapshot must be a NEW object on every write: React's
        // useSyncExternalStore compares snapshots by identity and would bail
        // out on a mutated object, leaving the picker invisible until some
        // unrelated render (typing) happened to run.
        let state = {
          open: false, query: '', notice: null, error: null, loading: false,
          hosts: null, groups: null,
        }
        store = {
          getSnapshot: () => state,
          subscribe(listener) {
            listeners.add(listener)
            return () => { listeners.delete(listener) }
          },
          update(patch) {
            state = { ...state, ...patch }
            for (const listener of [...listeners]) listener()
          },
        }
        pickerStores.set(key, store)
      }
      return store
    }

    /**
     * Follow one picker store through React's external-store hook.
     * @param store - shared store.
     * @returns the current state.
     */
    function usePickerState(store) {
      const read = React.useCallback(() => store.getSnapshot(), [store])
      const subscribe = React.useCallback(listener => store.subscribe(listener), [store])
      return React.useSyncExternalStore(subscribe, read)
    }

    /** Server catalog cache: the picker must open instantly, not after a round trip. */
    let catalog = { at: 0, hosts: null, groups: null, pending: null }

    /**
     * Load the server list once and reuse it briefly.
     * @param force - ignore the cache window.
     * @returns the catalog, or undefined when the Host did not answer.
     */
    async function loadCatalog(force) {
      const now = Date.now()
      if (!force && catalog.hosts !== null && now - catalog.at < 5000) return catalog
      if (catalog.pending !== null) return catalog.pending
      catalog.pending = callHost({ action: 'list' })
        .then((result) => {
          catalog = {
            at: Date.now(),
            hosts: result.ok === true ? result.hosts : null,
            groups: result.ok === true ? result.groups : null,
            pending: null,
          }
          return catalog
        })
        .catch(() => {
          catalog = { at: 0, hosts: null, groups: null, pending: null }
          return undefined
        })
      return catalog.pending
    }

    /**
     * Fill one open picker from the catalog.
     * @param store - the picker store that is open.
     * @param force - ignore the cache window.
     */
    async function fillPicker(store, force) {
      const current = store.getSnapshot()
      if (!current.open) return
      if (current.hosts === null) store.update({ loading: true })
      const result = await loadCatalog(force)
      if (!store.getSnapshot().open) return
      if (result === undefined || result.hosts === null) {
        store.update({ loading: false, error: 'page.error' })
        return
      }
      store.update({ loading: false, error: null, hosts: result.hosts, groups: result.groups })
    }

    /**
     * Round tool-row control matching the shell's own "+", right after it in the
     * composer toolbar. It toggles this plugin's server picker.
     * @param props - Session id, translations, and the slot's standard props.
     * @returns the trigger button.
     */
    function ComposerButton(props) {
      const t = props.t
      const store = pickerStoreFor(props.sessionId)
      const state = usePickerState(store)
      const open = state.open === true
      const label = open ? t('composer.close') : t('composer.open')

      // A composer that goes away (session switch) must not leave its picker up.
      useEffect(() => () => {
        if (store.getSnapshot().open) store.update({ open: false })
      }, [store])

      const onClick = () => {
        const next = !(store.getSnapshot().open === true)
        store.update({ open: next, query: '', error: null, notice: null })
        reportClient('button-click', `open=${String(next)}`)
        if (next) void fillPicker(store)
      }

      return h('button', {
        type: 'button',
        className: cx('ssh-chat-btn', open && 'ssh-chat-btn--open'),
        title: label,
        'aria-label': label,
        'aria-haspopup': 'dialog',
        'aria-expanded': open,
        onMouseDown: (event) => { event.preventDefault() },
        onClick,
      }, h(RackGlyph, { size: 16 }))
    }

    /**
     * The plugin stylesheet, mounted by a permanent frame-overlay entry so the
     * composer button and picker are styled even before the panel is opened.
     * @returns the style element.
     */
    function SshStyles() {
      return h('style', null, CSS_PAGE)
    }

    /**
     * One group of server rows in the picker.
     * @param props - section, translations, and the pick handler.
     * @returns the group block.
     */
    function PickerGroup({ section, t, onPick }) {
      const title = section.name === '' ? t('groups.none') : section.name
      return h('div', { className: 'ssh-popup-group' },
        h('div', { className: 'ssh-popup-group-name' }, title),
        section.hosts.map(host => h('button', {
          key: host.id,
          type: 'button',
          className: 'ssh-popup-row',
          onClick: () => onPick(host.label),
        },
          h('span', { className: 'ssh-popup-row-name' }, host.label),
          host.jumpLabel === ''
            ? null
            : h('span', { className: 'ssh-popup-row-meta' }, t('host.via', { name: host.jumpLabel })),
          host.note === ''
            ? null
            : h('span', { className: 'ssh-popup-row-note' }, host.note))))
    }

    /**
     * The server picker.
     *
     * It rides the composer's own overlay seat, which positions entries against
     * the card (bottom: 100% + gap) — the same seat the shell's slash menu uses —
     * so it opens above the composer, over the chat, and stays readable on a
     * solid surface.
     * @param props - Session id, translations, and the slot's standard props.
     * @returns the picker, or null while closed.
     */
    function ComposerPicker(props) {
      const t = props.t
      const actions = props.inputActions
      const store = pickerStoreFor(props.sessionId)
      const state = usePickerState(store)
      const open = state.open === true

      // Escape, or a pointer outside the picker and its button, closes it.
      useEffect(() => {
        if (!open) return undefined
        const onPointerDown = (event) => {
          const target = event.target
          if (target instanceof Element
            && (target.closest('.ssh-popup') !== null || target.closest('.ssh-chat-btn') !== null)) return
          store.update({ open: false })
        }
        const onKeyDown = (event) => {
          if (event.key === 'Escape') store.update({ open: false })
        }
        document.addEventListener('pointerdown', onPointerDown)
        document.addEventListener('keydown', onKeyDown)
        return () => {
          document.removeEventListener('pointerdown', onPointerDown)
          document.removeEventListener('keydown', onKeyDown)
        }
      }, [open, store])

      if (!open) return null

      const hosts = state.hosts === null ? [] : state.hosts
      const groups = state.groups === null ? [] : state.groups
      const needle = state.query.trim().toLowerCase()
      const matches = needle === ''
        ? hosts
        : hosts.filter(host => host.label.toLowerCase().includes(needle)
          || host.group.toLowerCase().includes(needle)
          || host.note.toLowerCase().includes(needle))

      const sections = []
      for (const group of groups) {
        const rows = matches.filter(host => host.groupId === group.id)
        if (rows.length > 0) sections.push({ id: group.id, name: group.name, hosts: rows })
      }
      const ungrouped = matches.filter(host => host.groupId === '')
      if (ungrouped.length > 0) sections.push({ id: '', name: '', hosts: ungrouped })

      const insert = (label) => {
        if (actions === undefined || typeof actions.captureInsertion !== 'function'
          || typeof actions.insertText !== 'function') return
        try {
          const span = actions.captureInsertion()
          actions.insertText(`${label} `, span)
        } catch {
          return
        }
        store.update({ open: false, query: '', notice: label })
      }

      let content
      if (state.error !== null) {
        content = h('p', { className: 'ssh-popup-hint' }, t(state.error))
      } else if (state.hosts === null) {
        content = h('p', { className: 'ssh-popup-hint' }, t('page.loading'))
      } else if (hosts.length === 0) {
        content = h('p', { className: 'ssh-popup-hint' }, t('menu.noServers'))
      } else {
        content = h('div', { className: 'ssh-popup-body' },
          h('input', {
            className: 'ssh-popup-search',
            type: 'text',
            value: state.query,
            placeholder: t('composer.search'),
            autoFocus: true,
            autoComplete: 'off',
            spellCheck: false,
            'aria-label': t('composer.search'),
            onChange: event => store.update({ query: event.target.value }),
          }),
          matches.length === 0
            ? h('p', { className: 'ssh-popup-hint' }, t('composer.empty'))
            : h('div', { className: 'ssh-popup-list' },
              sections.map(section => h(PickerGroup, {
                key: section.id === '' ? '__none__' : section.id,
                section,
                t,
                onPick: insert,
              }))))
      }

      return h('div', {
        className: 'ssh-popup',
        role: 'dialog',
        'aria-label': t('composer.open'),
        onMouseDown: event => event.preventDefault(),
      },
        h('div', { className: 'ssh-popup-head' },
          h('span', { className: 'ssh-popup-title' }, t('composer.open')),
          state.query === ''
            ? null
            : h('button', {
              type: 'button',
              className: 'ssh-popup-clear',
              title: t('composer.clear'),
              'aria-label': t('composer.clear'),
              onClick: () => store.update({ query: '' }),
            }, '×')),
        content,
        state.notice === null
          ? null
          : h('span', { className: 'ssh-popup-notice', role: 'status' }, t('menu.inserted', { name: state.notice })))
    }

    /* ------------------------------------------------------------ the page */

    /**
     * Copy the server name with transient feedback.
     * @param props - the name to copy and translations.
     * @returns the icon button.
     */
    function CopyName({ label, t }) {
      const wrap = useRef(null)
      const [state, setState] = useState('idle')
      const timer = useRef(undefined)
      useEffect(() => () => { clearTimeout(timer.current) }, [])
      const onClick = useCallback(async () => {
        const ok = await copyText(label, wrap.current)
        setState(ok ? 'copied' : 'failed')
        clearTimeout(timer.current)
        timer.current = setTimeout(() => setState('idle'), 1600)
      }, [label])
      const text = state === 'copied' ? t('host.copied') : state === 'failed' ? t('host.copyFailed') : t('host.copy')
      return h('span', { ref: wrap, className: 'ssh-copy-wrap' },
        h('button', {
          type: 'button',
          className: cx('ssh-icon-btn', state === 'copied' && 'ssh-icon-btn--ok'),
          title: text,
          'aria-label': text,
          onClick,
        }, state === 'copied' ? h(CheckGlyph, { size: 12 }) : h(CopyGlyph, { size: 12 })))
    }

    /**
     * One configured server row.
     * @param props - host view, translations, and actions.
     * @returns the row.
     */
    function HostRow({ host, t, locale, testing, installing, onEdit, onDelete, onTest, onInstallKey }) {
      const [confirming, setConfirming] = useState(false)
      const [confirmingKey, setConfirmingKey] = useState(false)
      const lastTest = host.lastTest
      const status = lastTest === null
        ? h('span', { className: 'ssh-status ssh-status--idle' }, t('host.never'))
        : h('span', { className: cx('ssh-status', lastTest.ok ? 'ssh-status--ok' : 'ssh-status--error') },
          `${lastTest.ok ? '✓' : '✕'} ${lastTest.message}`,
          h('span', { className: 'ssh-status-time' }, ` · ${formatTime(lastTest.at, locale)}`))

      return h('li', { className: 'ssh-row' },
        h('div', { className: 'ssh-row-main' },
          h('div', { className: 'ssh-row-head' },
            h('span', { className: 'ssh-row-name' }, host.label),
            h(CopyName, { label: host.label, t }),
            h('span', { className: 'ssh-badge' }, authLabel(t, host.auth)),
            host.jumpLabel === ''
              ? null
              : h('span', { className: 'ssh-badge' }, t('host.via', { name: host.jumpLabel })),
            host.hasPublicKey
              ? h('span', { className: 'ssh-badge', title: host.publicKeyFingerprint },
                host.publicKeyType === '' ? t('form.publicKey') : host.publicKeyType)
              : null,
            host.fingerprint !== ''
              ? h('span', { className: 'ssh-badge ssh-badge--pinned' }, t('host.pinned'))
              : null),
          h('div', { className: 'ssh-row-address' }, `${host.username}@${host.host}:${host.port}`),
          host.note !== '' ? h('div', { className: 'ssh-row-note' }, host.note) : null,
          status),
        h('div', { className: 'ssh-row-actions' },
          confirming
            ? [
              h('span', { key: 'question', className: 'ssh-confirm-text' }, t('host.confirm')),
              h('button', {
                key: 'yes',
                type: 'button',
                className: 'ssh-btn ssh-btn--danger',
                onClick: () => { setConfirming(false); onDelete(host) },
              }, t('host.confirmYes')),
              h('button', {
                key: 'no',
                type: 'button',
                className: 'ssh-btn',
                onClick: () => setConfirming(false),
              }, t('host.confirmNo')),
            ]
            : confirmingKey
              ? [
                h('span', { key: 'question', className: 'ssh-confirm-text' }, t('host.installKey.confirm')),
                h('button', {
                  key: 'yes',
                  type: 'button',
                  className: 'ssh-btn ssh-btn--primary',
                  onClick: () => { setConfirmingKey(false); onInstallKey(host) },
                }, t('host.installKey.confirmYes')),
                h('button', {
                  key: 'no',
                  type: 'button',
                  className: 'ssh-btn',
                  onClick: () => setConfirmingKey(false),
                }, t('host.installKey.confirmNo')),
              ]
              : [
                host.hasPublicKey
                  ? h('button', {
                    key: 'install-key',
                    type: 'button',
                    className: 'ssh-btn',
                    title: t('host.installKey.title'),
                    disabled: installing,
                    onClick: () => setConfirmingKey(true),
                  }, installing ? t('host.testing') : t('host.installKey'))
                  : null,
                h('button', {
                  key: 'test',
                type: 'button',
                className: 'ssh-btn',
                disabled: testing,
                onClick: () => onTest(host),
              }, testing ? t('host.testing') : t('host.test')),
              h('button', {
                key: 'edit',
                type: 'button',
                className: 'ssh-btn',
                onClick: () => onEdit(host),
              }, t('host.edit')),
              h('button', {
                key: 'delete',
                type: 'button',
                className: 'ssh-btn ssh-btn--danger',
                onClick: () => setConfirming(true),
              }, t('host.delete')),
              ]))
    }

    /**
     * The add/edit form, including secret fields that never echo stored values.
     * @param props - initial host, groups, hosts for the jump select, callbacks.
     * @returns the form card.
     */
    function HostEditor({ initial, groups, hosts, initialGroupId, t, onCancel, onSaved }) {
      const [draft, setDraft] = useState(() => ({
        id: initial === undefined ? '' : initial.id,
        label: initial === undefined ? '' : initial.label,
        host: initial === undefined ? '' : initial.host,
        port: initial === undefined ? '22' : String(initial.port),
        username: initial === undefined ? '' : initial.username,
        auth: initial === undefined ? 'system' : initial.auth,
        groupId: initial === undefined ? (initialGroupId ?? '') : initial.groupId,
        jumpHostId: initial === undefined ? '' : initial.jumpHostId,
        note: initial === undefined ? '' : initial.note,
        password: '',
        privateKey: '',
        passphrase: '',
        publicKey: '',
      }))
      const [busy, setBusy] = useState(false)
      const [error, setError] = useState(null)
      const [probe, setProbe] = useState(null)

      const update = useCallback((field) => (event) => {
        const value = event.target.value
        setDraft(current => ({ ...current, [field]: value }))
      }, [])

      const jumpOptions = useMemo(
        () => hosts.filter(entry => entry.id !== draft.id),
        [hosts, draft.id],
      )

      // A local-key host authenticates with whatever is already on this machine,
      // so the form asks the Host which keys that would be and shows them. This
      // is what makes "it just works like a terminal" visible instead of a guess.
      const localKeys = draft.auth === 'agent' || draft.auth === 'system'
      useEffect(() => {
        if (!localKeys) {
          setProbe(null)
          return undefined
        }
        const host = draft.host.trim()
        const username = draft.username.trim()
        if (host === '' || username === '') {
          setProbe(null)
          return undefined
        }
        let dropped = false
        const timer = setTimeout(async () => {
          try {
            const result = await callHost({
              action: 'probe-keys', host, username, port: Number(draft.port) || 22,
            })
            if (!dropped) setProbe(result)
          } catch {
            if (!dropped) setProbe(null)
          }
        }, 450)
        return () => {
          dropped = true
          clearTimeout(timer)
        }
      }, [localKeys, draft.host, draft.username, draft.port])

      const submit = useCallback(async (event) => {
        event.preventDefault()
        if (busy) return
        if (draft.label.trim() === '' || draft.host.trim() === '' || draft.username.trim() === '') {
          setError(t('form.required'))
          return
        }
        setBusy(true)
        setError(null)
        const payload = {
          label: draft.label.trim(),
          host: draft.host.trim(),
          port: Number(draft.port),
          username: draft.username.trim(),
          auth: draft.auth,
          groupId: draft.groupId,
          jumpHostId: draft.jumpHostId,
          note: draft.note.trim(),
        }
        if (draft.id !== '') payload.id = draft.id
        if (draft.auth === 'password' && draft.password !== '') payload.password = draft.password
        if (draft.auth === 'key') {
          if (draft.privateKey.trim() !== '') payload.privateKey = draft.privateKey
          if (draft.passphrase !== '') payload.passphrase = draft.passphrase
        }
        if (draft.publicKey.trim() !== '') payload.publicKey = draft.publicKey
        else if (initial !== undefined && initial.hasPublicKey === true) payload.publicKey = ''
        try {
          const result = await callHost({ action: 'save', host: payload })
          if (result.ok !== true) setError(errorText(t, result))
          else onSaved(result)
        } catch {
          setError(t('page.error'))
        } finally {
          setBusy(false)
        }
      }, [busy, draft, onSaved, t])

      const storedPassword = initial !== undefined && initial.hasPassword === true
      const storedKey = initial !== undefined && initial.hasPrivateKey === true
      const storedPublicKey = initial !== undefined && initial.hasPublicKey === true

      return h('form', { className: 'ssh-card ssh-form', onSubmit: submit },
        h('div', { className: 'ssh-form-title' },
          initial === undefined ? t('form.new') : t('form.edit')),
        h('div', { className: 'ssh-grid' },
          h('label', { className: 'ssh-field ssh-field--wide' },
            h('span', { className: 'ssh-label' }, t('form.name')),
            h('input', {
              className: 'ssh-input',
              type: 'text',
              value: draft.label,
              onChange: update('label'),
              autoComplete: 'off',
              spellCheck: false,
            }),
            h('span', { className: 'ssh-hint' }, t('form.name.hint'))),
          h('label', { className: 'ssh-field ssh-field--grow' },
            h('span', { className: 'ssh-label' }, t('form.host')),
            h('input', {
              className: 'ssh-input',
              type: 'text',
              value: draft.host,
              onChange: update('host'),
              placeholder: 'server.example.com',
              autoComplete: 'off',
              spellCheck: false,
            })),
          h('label', { className: 'ssh-field ssh-field--port' },
            h('span', { className: 'ssh-label' }, t('form.port')),
            h('input', {
              className: 'ssh-input',
              type: 'number',
              min: 1,
              max: 65535,
              value: draft.port,
              onChange: update('port'),
            })),
          h('label', { className: 'ssh-field' },
            h('span', { className: 'ssh-label' }, t('form.user')),
            h('input', {
              className: 'ssh-input',
              type: 'text',
              value: draft.username,
              onChange: update('username'),
              autoComplete: 'off',
              spellCheck: false,
            })),
          h('label', { className: 'ssh-field' },
            h('span', { className: 'ssh-label' }, t('form.auth')),
            h('select', {
              className: 'ssh-input ssh-select',
              value: draft.auth,
              onChange: update('auth'),
            },
              h('option', { value: 'agent' }, t('host.auth.agent')),
              h('option', { value: 'system' }, t('host.auth.system')),
              h('option', { value: 'password' }, t('host.auth.password')),
              h('option', { value: 'key' }, t('host.auth.key'))),
            localKeys
              ? h('span', { className: 'ssh-hint' },
                draft.auth === 'system' ? t('form.auth.system.hint') : t('form.auth.agent.hint'))
              : null,
            localKeys
              ? h('span', { className: 'ssh-hint' },
                probe === null
                  ? t('form.auth.probe.loading')
                  : probe.ok !== true || (probe.files.length === 0 && probe.agent !== true)
                    ? t('form.auth.probe.none')
                    : t('form.auth.probe.files', {
                      value: [
                        ...probe.files.map(file => file.name),
                        ...probe.agent === true ? [t('form.auth.probe.agent')] : [],
                      ].join(', '),
                    }))
              : null),
          h('label', { className: 'ssh-field' },
            h('span', { className: 'ssh-label' }, t('form.group')),
            h('select', {
              className: 'ssh-input ssh-select',
              value: draft.groupId,
              onChange: update('groupId'),
            },
              h('option', { value: '' }, t('form.group.none')),
              groups.map(group => h('option', { key: group.id, value: group.id }, group.name)))),
          h('label', { className: 'ssh-field' },
            h('span', { className: 'ssh-label' }, t('form.jump')),
            h('select', {
              className: 'ssh-input ssh-select',
              value: draft.jumpHostId,
              onChange: update('jumpHostId'),
            },
              h('option', { value: '' }, t('form.jump.none')),
              jumpOptions.map(host => h('option', { key: host.id, value: host.id },
                host.group === '' ? host.label : `${host.group} · ${host.label}`))),
            h('span', { className: 'ssh-hint' }, t('form.jump.hint'))),
          draft.auth === 'password'
            ? h('label', { className: 'ssh-field ssh-field--wide' },
              h('span', { className: 'ssh-label' }, t('form.password')),
              h('input', {
                className: 'ssh-input',
                type: 'password',
                value: draft.password,
                onChange: update('password'),
                autoComplete: 'new-password',
                placeholder: storedPassword ? '••••••••' : '',
              }),
              storedPassword ? h('span', { className: 'ssh-hint' }, t('form.password.stored')) : null)
            : null,
          draft.auth === 'key'
            ? [
              h('label', { key: 'key', className: 'ssh-field ssh-field--wide' },
                h('span', { className: 'ssh-label' }, t('form.key')),
                h('textarea', {
                  className: 'ssh-input ssh-textarea',
                  value: draft.privateKey,
                  onChange: update('privateKey'),
                  rows: 5,
                  spellCheck: false,
                  placeholder: storedKey ? '••••••••' : '-----BEGIN OPENSSH PRIVATE KEY-----',
                }),
                h('span', { className: 'ssh-hint' }, storedKey ? t('form.key.stored') : t('form.key.hint'))),
              h('label', { key: 'passphrase', className: 'ssh-field ssh-field--wide' },
                h('span', { className: 'ssh-label' }, t('form.passphrase')),
                h('input', {
                  className: 'ssh-input',
                  type: 'password',
                  value: draft.passphrase,
                  onChange: update('passphrase'),
                  autoComplete: 'new-password',
                })),
            ]
            : null,
          h('label', { key: 'publicKey', className: 'ssh-field ssh-field--wide' },
            h('span', { className: 'ssh-label' }, t('form.publicKey')),
            h('textarea', {
              className: 'ssh-input ssh-textarea',
              value: draft.publicKey,
              onChange: update('publicKey'),
              rows: 3,
              spellCheck: false,
              placeholder: storedPublicKey && initial.publicKey !== '' ? initial.publicKey : 'ssh-ed25519 AAAA... user@host',
            }),
            h('span', { className: 'ssh-hint' },
              storedPublicKey ? t('form.publicKey.stored') : t('form.publicKey.hint')),
            storedPublicKey && initial.publicKeyFingerprint !== ''
              ? h('span', { className: 'ssh-hint' },
                t('form.publicKey.fingerprint', { value: initial.publicKeyFingerprint }))
              : null,
            storedPublicKey && initial.publicKeyInstalledAt !== ''
              ? h('span', { className: 'ssh-hint' },
                t('form.publicKey.installed', { value: initial.publicKeyInstalledAt }))
              : null),
          h('label', { className: 'ssh-field ssh-field--wide' },
            h('span', { className: 'ssh-label' }, t('form.note')),
            h('input', {
              className: 'ssh-input',
              type: 'text',
              value: draft.note,
              onChange: update('note'),
              spellCheck: false,
            }),
            h('span', { className: 'ssh-hint' }, t('form.note.hint')))),
        error !== null ? h('p', { className: 'ssh-error', role: 'alert' }, error) : null,
        h('div', { className: 'ssh-form-actions' },
          h('button', { type: 'submit', className: 'ssh-btn ssh-btn--primary', disabled: busy },
            busy ? t('form.saving') : t('form.save')),
          h('button', { type: 'button', className: 'ssh-btn', onClick: onCancel, disabled: busy },
            t('form.cancel'))))
    }

    /**
     * One group's header plus its rows.
     * @param props - section, translations, and the shared row/group actions.
     * @returns the section.
     */
    function GroupSection({
      section, named, t, renaming, renameValue, confirming, onRenameStart, onRenameChange,
      onRenameCommit, onRenameCancel, onDeleteStart, onDeleteCommit, onDeleteCancel,
      children,
    }) {
      const head = renaming
        ? h('form', {
          className: 'ssh-group-rename',
          onSubmit: (event) => { event.preventDefault(); onRenameCommit() },
        },
          h('input', {
            className: 'ssh-input ssh-input--inline',
            type: 'text',
            value: renameValue,
            autoFocus: true,
            onChange: event => onRenameChange(event.target.value),
            onKeyDown: (event) => { if (event.key === 'Escape') onRenameCancel() },
            'aria-label': t('groups.rename'),
          }),
          h('button', { type: 'submit', className: 'ssh-icon-btn', title: t('groups.save'), 'aria-label': t('groups.save') },
            h(CheckGlyph, { size: 12 })),
          h('button', {
            type: 'button',
            className: 'ssh-icon-btn',
            title: t('groups.cancel'),
            'aria-label': t('groups.cancel'),
            onClick: onRenameCancel,
          }, h(CrossGlyph, { size: 12 })))
        : h('div', { className: 'ssh-group-title' },
          h('span', { className: 'ssh-group-name' }, section.name === '' ? t('groups.none') : section.name),
          h('span', { className: 'ssh-group-count' }, String(section.hosts.length)),
          named && !confirming
            ? h('span', { className: 'ssh-group-tools' },
              h('button', {
                type: 'button',
                className: 'ssh-icon-btn',
                title: t('groups.rename'),
                'aria-label': t('groups.rename'),
                onClick: onRenameStart,
              }, h(PencilGlyph, { size: 12 })),
              h('button', {
                type: 'button',
                className: 'ssh-icon-btn ssh-icon-btn--danger',
                title: t('groups.delete'),
                'aria-label': t('groups.delete'),
                onClick: onDeleteStart,
              }, h(CrossGlyph, { size: 12 })))
            : null)

      return h('section', { className: 'ssh-group' },
        confirming
          ? h('div', { className: 'ssh-group-confirm' },
            h('span', null, t('groups.confirmDelete')),
            h('button', { type: 'button', className: 'ssh-btn ssh-btn--danger ssh-btn--inline', onClick: onDeleteCommit },
              t('groups.confirmYes')),
            h('button', { type: 'button', className: 'ssh-btn ssh-btn--inline', onClick: onDeleteCancel },
              t('groups.confirmNo')))
          : h('div', { className: 'ssh-group-head' }, head),
        children === undefined
          ? h('p', { className: 'ssh-group-empty' }, t('groups.empty'))
          : h('ul', { className: 'ssh-list' }, children))
    }

    /**
     * The panel page: groups, servers, the inline editor, and connection tests.
     * @param props - translations from the slot's locale binding.
     * @returns the page.
     */
    function SshServersPage(props) {
      const t = props.t
      const locale = typeof props.locale === 'string'
        ? props.locale
        : (typeof navigator !== 'undefined' && navigator.language) || 'en'
      // Translate through a ref so the data callbacks stay identity-stable.
      const translate = useRef(t)
      translate.current = t
      const [data, setData] = useState(null)
      const [filter, setFilter] = useState('all')
      const [editing, setEditing] = useState(null)
      const [groupDraft, setGroupDraft] = useState(null)
      const [groupConfirm, setGroupConfirm] = useState(null)
      const [error, setError] = useState(null)
      const [notice, setNotice] = useState(null)
      const [testingId, setTestingId] = useState(null)
      const [installingId, setInstallingId] = useState(null)
      const alive = useRef(true)

      // A remount (React may mount, unmount, and mount again) must revive the
      // flag, so the mount effect re-arms it instead of only clearing it.
      useEffect(() => {
        alive.current = true
        return () => { alive.current = false }
      }, [])

      const applyResult = useCallback((result) => {
        setData({ groups: result.groups, hosts: result.hosts })
        setError(null)
        return result
      }, [])

      const request = useCallback(async (body) => {
        const result = await callHost(body)
        if (result.ok === true) return applyResult(result)
        return result
      }, [applyResult])

      const refresh = useCallback(async () => {
        try {
          const result = await callHost({ action: 'list' })
          if (!alive.current) return
          if (result.ok !== true) {
            setError(errorText(translate.current, result))
            return
          }
          applyResult(result)
        } catch {
          if (alive.current) setError(translate.current('page.error'))
        }
      }, [applyResult])

      useEffect(() => { refresh() }, [refresh])

      const groups = data === null ? [] : data.groups
      const hosts = data === null ? [] : data.hosts

      const sections = useMemo(() => {
        if (data === null) return []
        if (filter === 'none') {
          return [{ id: '', name: '', hosts: hosts.filter(host => host.groupId === '') }]
        }
        if (filter !== 'all') {
          const group = groups.find(entry => entry.id === filter)
          if (group === undefined) return [{ id: '', name: '', hosts }]
          return [{ id: group.id, name: group.name, hosts: hosts.filter(host => host.groupId === group.id) }]
        }
        const list = groups.map(group => ({
          id: group.id,
          name: group.name,
          hosts: hosts.filter(host => host.groupId === group.id),
        }))
        const ungrouped = hosts.filter(host => host.groupId === '')
        if (ungrouped.length > 0) list.push({ id: '', name: '', hosts: ungrouped })
        return list
      }, [data, filter, groups, hosts])

      const counts = useMemo(() => {
        const map = new Map()
        for (const host of hosts) map.set(host.groupId, (map.get(host.groupId) ?? 0) + 1)
        return map
      }, [hosts])

      const startCreate = useCallback(() => {
        setNotice(null)
        const initialGroupId = filter === 'all' || filter === 'none' ? '' : filter
        setEditing({ mode: 'create', initialGroupId })
      }, [filter])

      const startEdit = useCallback((host) => {
        setNotice(null)
        setEditing({ mode: 'edit', host })
      }, [])

      const saved = useCallback((result) => {
        setEditing(null)
        applyResult(result)
        setNotice({ kind: 'ok', text: translate.current('notice.saved') })
      }, [applyResult])

      const removeHost = useCallback(async (host) => {
        try {
          const result = await request({ action: 'delete', id: host.id })
          if (result.ok !== true) {
            setNotice({ kind: 'error', text: errorText(translate.current, result) })
            return
          }
          setNotice({ kind: 'ok', text: `${host.label}: ${translate.current('notice.deleted')}` })
          if (filter !== 'all' && filter !== 'none') {
            const stillThere = result.groups.some(group => group.id === filter)
            if (!stillThere) setFilter('all')
          }
        } catch {
          setNotice({ kind: 'error', text: translate.current('page.error') })
        }
      }, [filter, request])

      const testHost = useCallback(async (host) => {
        setTestingId(host.id)
        setNotice(null)
        try {
          const result = await callHost({ action: 'test', id: host.id })
          if (result.ok !== true) {
            setNotice({ kind: 'error', text: errorText(translate.current, result) })
          } else {
            applyResult(result)
            if (result.test !== undefined) {
              setNotice({
                kind: result.test.ok === true ? 'ok' : 'error',
                text: `${host.label}: ${result.test.message}`,
              })
            }
          }
        } catch {
          setNotice({ kind: 'error', text: translate.current('page.error') })
        } finally {
          setTestingId(null)
        }
      }, [applyResult])

      const installKey = useCallback(async (host) => {
        setInstallingId(host.id)
        setNotice(null)
        try {
          const result = await callHost({ action: 'install-key', id: host.id })
          if (result.ok !== true) {
            setNotice({ kind: 'error', text: errorText(translate.current, result) })
          } else {
            applyResult(result)
            const install = result.install
            setNotice({
              kind: 'ok',
              text: install !== undefined && install.alreadyPresent === true
                ? `${host.label}: ${translate.current('host.installKey.present')}`
                : `${host.label}: ${translate.current('host.installKey.done')}`,
            })
          }
        } catch {
          setNotice({ kind: 'error', text: translate.current('page.error') })
        } finally {
          setInstallingId(null)
        }
      }, [applyResult])

      const submitGroup = useCallback(async (name, renameId) => {
        const action = renameId === undefined ? 'group-add' : 'group-rename'
        const body = renameId === undefined ? { action, name } : { action, id: renameId, name }
        const result = await request(body)
        if (result.ok !== true) {
          setNotice({ kind: 'error', text: errorText(translate.current, result) })
          return false
        }
        setGroupDraft(null)
        setNotice({
          kind: 'ok',
          text: translate.current(renameId === undefined ? 'groups.created' : 'groups.renamed'),
        })
        return true
      }, [request])

      const deleteGroup = useCallback(async (groupId) => {
        const result = await request({ action: 'group-delete', id: groupId })
        setGroupConfirm(null)
        if (result.ok !== true) {
          setNotice({ kind: 'error', text: errorText(translate.current, result) })
          return
        }
        if (filter === groupId) setFilter('all')
        setNotice({ kind: 'ok', text: translate.current('groups.deleted') })
      }, [filter, request])

      const rowsFor = useCallback((section) => section.hosts.map(host => h(HostRow, {
        key: host.id,
        host,
        t,
        locale,
        testing: testingId === host.id,
        installing: installingId === host.id,
        onEdit: startEdit,
        onDelete: removeHost,
        onTest: testHost,
        onInstallKey: installKey,
      })), [installKey, installingId, locale, removeHost, startEdit, t, testHost, testingId])

      return h('main', { className: 'ssh-page' },
        h('div', { className: 'ssh-scroll' },
          h('div', { className: 'ssh-content' },
            h('header', { className: 'ssh-head' },
              h('h1', null, t('page.title')),
              h('div', { className: 'ssh-head-actions' },
                !editing
                  ? h('button', { type: 'button', className: 'ssh-btn ssh-btn--primary', onClick: startCreate }, t('page.add'))
                  : null,
                h('button', { type: 'button', className: 'ssh-btn', onClick: refresh }, t('page.refresh')))),
            h('p', { className: 'ssh-lede' }, t('page.lede')),
            notice !== null
              ? h('div', {
                className: cx('ssh-notice', notice.kind === 'ok' ? 'ssh-notice--ok' : 'ssh-notice--error'),
                role: 'status',
              }, notice.text)
              : null,
            error !== null
              ? h('div', { className: 'ssh-notice ssh-notice--error', role: 'alert' },
                h('span', null, error),
                h('button', { type: 'button', className: 'ssh-btn ssh-btn--inline', onClick: refresh }, t('page.retry')))
              : null,
            data === null && error === null
              ? h('p', { className: 'ssh-loading' }, t('page.loading'))
              : null,
            data !== null
              ? h('div', { className: 'ssh-chipbar' },
                h('div', {
                  className: 'ssh-chips',
                  role: 'tablist',
                  'aria-label': t('panel.label'),
                },
                h('button', {
                  type: 'button',
                  role: 'tab',
                  'aria-selected': filter === 'all',
                  className: cx('ssh-chip', filter === 'all' && 'ssh-chip--active'),
                  onClick: () => setFilter('all'),
                }, t('groups.all'), h('span', { className: 'ssh-chip-count' }, String(hosts.length))),
                groups.map((group) => {
                  const count = counts.get(group.id) ?? 0
                  return h('button', {
                    key: group.id,
                    type: 'button',
                    role: 'tab',
                    'aria-selected': filter === group.id,
                    className: cx('ssh-chip', filter === group.id && 'ssh-chip--active'),
                    onClick: () => setFilter(group.id),
                  }, group.name, h('span', { className: 'ssh-chip-count' }, String(count)))
                }),
                (counts.get('') ?? 0) > 0
                  ? h('button', {
                    type: 'button',
                    role: 'tab',
                    'aria-selected': filter === 'none',
                    className: cx('ssh-chip', filter === 'none' && 'ssh-chip--active'),
                    onClick: () => setFilter('none'),
                  }, t('groups.none'), h('span', { className: 'ssh-chip-count' }, String(counts.get('') ?? 0)))
                  : null),
                groupDraft !== null && groupDraft.mode === 'create'
                  ? h('form', {
                    className: 'ssh-group-rename',
                    onSubmit: (event) => { event.preventDefault(); submitGroup(groupDraft.name) },
                  },
                    h('input', {
                      className: 'ssh-input ssh-input--inline',
                      type: 'text',
                      value: groupDraft.name,
                      autoFocus: true,
                      placeholder: t('groups.namePlaceholder'),
                      onChange: event => setGroupDraft({ mode: 'create', name: event.target.value }),
                      onKeyDown: (event) => { if (event.key === 'Escape') setGroupDraft(null) },
                      'aria-label': t('groups.add'),
                    }),
                    h('button', { type: 'submit', className: 'ssh-icon-btn', title: t('groups.save'), 'aria-label': t('groups.save') },
                      h(CheckGlyph, { size: 12 })),
                    h('button', {
                      type: 'button',
                      className: 'ssh-icon-btn',
                      title: t('groups.cancel'),
                      'aria-label': t('groups.cancel'),
                      onClick: () => setGroupDraft(null),
                    }, h(CrossGlyph, { size: 12 })))
                  : h('button', {
                    type: 'button',
                    className: 'ssh-chip ssh-chip--ghost',
                    onClick: () => setGroupDraft({ mode: 'create', name: '' }),
                  }, t('groups.add')))
              : null,
            editing !== null
              ? h(HostEditor, {
                key: editing.mode === 'edit' ? editing.host.id : 'new',
                initial: editing.mode === 'edit' ? editing.host : undefined,
                initialGroupId: editing.mode === 'create' ? editing.initialGroupId : undefined,
                groups,
                hosts,
                t,
                onCancel: () => setEditing(null),
                onSaved: saved,
              })
              : null,
            data !== null && hosts.length === 0 && groups.length === 0
              ? h('div', { className: 'ssh-empty' },
                h('div', { className: 'ssh-empty-title' }, t('empty.title')),
                h('div', { className: 'ssh-empty-body' }, t('empty.body')))
              : null,
            data !== null && sections.length > 0
              ? sections.map(section => h(GroupSection, {
                key: section.id === '' ? '__none__' : section.id,
                section,
                named: section.id !== '',
                t,
                renaming: groupDraft !== null && groupDraft.mode === 'rename' && groupDraft.id === section.id,
                renameValue: groupDraft !== null && groupDraft.mode === 'rename' ? groupDraft.name : '',
                confirming: groupConfirm === section.id,
                onRenameStart: () => setGroupDraft({ mode: 'rename', id: section.id, name: section.name }),
                onRenameChange: value => setGroupDraft({ mode: 'rename', id: section.id, name: value }),
                onRenameCommit: () => submitGroup(
                  groupDraft !== null && groupDraft.mode === 'rename' ? groupDraft.name : '',
                  section.id,
                ),
                onRenameCancel: () => setGroupDraft(null),
                onDeleteStart: () => setGroupConfirm(section.id),
                onDeleteCommit: () => deleteGroup(section.id),
                onDeleteCancel: () => setGroupConfirm(null),
              }, section.hosts.length === 0 ? undefined : rowsFor(section)))
              : null)))
    }

    /**
     * Register the sidebar row, the page, and the composer picker.
     * @param ctx - browser Context with slots and locale.
     */
    function apply(ctx) {
      try {
        applyInner(ctx)
        reportClient('applied', PANEL_ID + ': panel and sidebar registered')
      } catch (error) {
        reportClient('apply-error', error && error.stack ? error.stack : String(error))
        throw error
      }
    }

    /**
     * The actual registration body; apply wraps it so a failure reaches the Host log.
     * @param ctx - browser Context with slots and locale.
     */
    function applyInner(ctx) {
      ctx.effect(() => ctx.locale.register(NS, { en, ru }), 'ssh-servers: dictionaries')
      // Warm the server catalog now so the composer popup opens with rows
      // already in hand instead of waiting on a round trip.
      void loadCatalog(false)
      const t = ctx.locale.bind(NS)
      /** Active locale id, read fresh so a switch reaches the panel's date format. */
      const readLocale = () => {
        const snapshot = ctx.locale.getSnapshot()
        return typeof snapshot?.active === 'string' ? snapshot.active : 'en'
      }
      const injected = () => ({ t, locale: readLocale() })
      ctx.slots.inject('main', () => ctx.slots.register({
        name: 'main',
        key: PANEL_ID,
        locale: NS,
        inject: injected,
      }, SshServersPage))
      ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
        name: 'sidebar.panellist',
        id: PANEL_ID,
        order: 20,
        locale: NS,
        label: () => t('panel.label'),
      }, RackGlyph))
      // Composer seats: the round button in the session tool row, the picker in
      // the composer's overlay seat, and a permanent frame-overlay entry that
      // mounts the stylesheet for both.
      ctx.slots.inject('conversation.input.left', () => ctx.slots.register({
        name: 'conversation.input.left',
        id: COMPOSER_ID,
        order: 15,
        locale: NS,
      }, ComposerButton))
      ctx.slots.inject('conversation.input.overlay', () => ctx.slots.register({
        name: 'conversation.input.overlay',
        id: COMPOSER_ID,
        order: 100,
        locale: NS,
      }, ComposerPicker))
      ctx.slots.inject('shell.overlay', () => ctx.slots.register({
        name: 'shell.overlay',
        id: `${COMPOSER_ID}.styles`,
        order: 100,
      }, SshStyles))
    }

    const CSS_PAGE = `
.ssh-page { display: flex; width: 100%; height: 100%; min-width: 0; min-height: 0; overflow: hidden;
  color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-base);
  font-size: 14px; line-height: 1.6; }
.ssh-scroll { flex: 1; min-height: 0; overflow: auto; scrollbar-gutter: stable; }
.ssh-content { max-width: 960px; margin: 0 auto; padding: 0 clamp(24px, 4vw, 48px) 48px; }
.ssh-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 16px; padding-top: 28px; margin-bottom: 12px; }
.ssh-head h1 { margin: 0; font-size: 20px; line-height: 28px; font-weight: 500; }
.ssh-head-actions { display: flex; align-items: center; gap: 8px; }
.ssh-lede { margin: 0 0 20px; max-width: 68ch; color: var(--dsw-alias-label-secondary); font-size: 13px; }

/* Buttons follow the host's own recipe: an outline button is a hairline inset
   ring over transparent, and the primary variant pairs the designed fill with
   the designed foreground. Filling with --dsw-alias-brand-primary is wrong:
   that token is ink (near-white in the dark theme), not an accent. */
.ssh-btn { display: inline-flex; align-items: center; justify-content: center; gap: 4px;
  height: 28px; padding: 0 12px; border: none; border-radius: var(--dsw-radius-sm, 8px);
  background: transparent; color: var(--dsw-alias-label-primary);
  box-shadow: inset 0 0 0 var(--dsh-hairline-width, 0.5px) var(--dsw-alias-border-l3);
  font: inherit; font-size: 13px; line-height: 18px; cursor: pointer; white-space: nowrap; }
@media (hover: hover) {
  .ssh-btn:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover); }
}
.ssh-btn:active:not(:disabled) { background: var(--dsw-alias-interactive-bg-active); }
.ssh-btn:disabled { opacity: 0.4; cursor: not-allowed; }
.ssh-btn:focus-visible {
  outline: 2px solid var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary));
  outline-offset: 2px;
}
.ssh-btn--primary { background: var(--dsw-alias-button-primary-fill);
  color: var(--dsw-alias-label-primary-foreground); box-shadow: none; font-weight: 500; }
@media (hover: hover) {
  /* Shifting the fill toward its own foreground keeps the pair readable in
     both themes; the branded hover token drops to dark grey and would not. */
  .ssh-btn--primary:hover:not(:disabled) {
    background: color-mix(in srgb, var(--dsw-alias-button-primary-fill) 85%, var(--dsw-alias-label-primary-foreground));
  }
}
.ssh-btn--primary:active:not(:disabled) {
  background: color-mix(in srgb, var(--dsw-alias-button-primary-fill) 72%, var(--dsw-alias-label-primary-foreground));
}
.ssh-btn--danger { color: var(--dsw-alias-state-error-primary); }
.ssh-btn--inline { height: 24px; padding: 0 10px; margin-left: 8px; font-size: 12px; }

.ssh-icon-btn { display: inline-flex; align-items: center; justify-content: center;
  width: 22px; height: 22px; padding: 0; border: none; border-radius: var(--dsw-radius-sm, 8px);
  background: transparent; color: var(--dsw-alias-label-secondary);
  box-shadow: inset 0 0 0 var(--dsh-hairline-width, 0.5px) var(--dsw-alias-border-l3);
  cursor: pointer; flex: none; }
@media (hover: hover) {
  .ssh-icon-btn:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover);
    color: var(--dsw-alias-label-primary); }
}
.ssh-icon-btn:focus-visible {
  outline: 2px solid var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary));
  outline-offset: 2px;
}
.ssh-icon-btn--ok { color: var(--dsw-alias-state-success-primary); }
.ssh-icon-btn--danger:hover:not(:disabled) { color: var(--dsw-alias-state-error-primary); }

.ssh-card { border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l1);
  border-radius: var(--dsw-radius-md, 12px); background: var(--dsw-alias-card-fill); }

.ssh-form { display: flex; flex-direction: column; gap: 14px; padding: 18px; margin-bottom: 20px; }
.ssh-form-title { font-size: 14px; font-weight: 500; }
.ssh-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; }
.ssh-field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.ssh-field--wide { grid-column: 1 / -1; }
.ssh-field--grow { grid-column: span 2; }
.ssh-field--port { max-width: 120px; }
.ssh-label { font-size: 12px; font-weight: 500; color: var(--dsw-alias-label-secondary); }
.ssh-hint { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.ssh-input { width: 100%; box-sizing: border-box; min-height: 30px; padding: 5px 8px;
  font: inherit; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-primary);
  background: var(--dsw-alias-bg-base); border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l4);
  border-radius: var(--dsw-radius-sm, 8px); }
.ssh-input::placeholder { color: var(--dsw-alias-label-tertiary); }
.ssh-input:focus { outline: none;
  border-color: var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary)); }
.ssh-input--inline { width: auto; min-width: 160px; height: 26px; min-height: 26px; }
.ssh-textarea { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px; line-height: 1.5; resize: vertical; }
.ssh-select { appearance: auto; }
.ssh-form-actions { display: flex; gap: 8px; padding-top: 2px; }
.ssh-error { margin: 0; font-size: 13px; color: var(--dsw-alias-state-error-primary); }

.ssh-chipbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 0 0 18px; }
.ssh-chips { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 0; }
.ssh-chip { display: inline-flex; align-items: center; gap: 6px; height: 26px; padding: 0 10px;
  border: none; border-radius: 999px; background: transparent; color: var(--dsw-alias-label-secondary);
  box-shadow: inset 0 0 0 var(--dsh-hairline-width, 0.5px) var(--dsw-alias-border-l3);
  font: inherit; font-size: 12px; line-height: 16px; cursor: pointer; white-space: nowrap; }
@media (hover: hover) {
  .ssh-chip:hover { background: var(--dsw-alias-interactive-bg-hover); color: var(--dsw-alias-label-primary); }
}
.ssh-chip:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary));
  outline-offset: 2px; }
.ssh-chip--active { background: var(--dsw-alias-interactive-bg-active); color: var(--dsw-alias-label-primary);
  box-shadow: inset 0 0 0 1px var(--dsw-alias-border-l4); }
.ssh-chip--ghost { color: var(--dsw-alias-label-tertiary); }
.ssh-chip-count { color: var(--dsw-alias-label-tertiary); font-variant-numeric: tabular-nums; }
.ssh-chip--active .ssh-chip-count { color: var(--dsw-alias-label-secondary); }

.ssh-group { margin-bottom: 22px; }
.ssh-group-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; min-height: 24px; }
.ssh-group-title { display: flex; align-items: center; gap: 8px; min-width: 0; }
.ssh-group-name { font-size: 13px; font-weight: 500; }
.ssh-group-count { font-size: 11px; line-height: 16px; padding: 0 6px; border-radius: 999px;
  color: var(--dsw-alias-label-tertiary); background: var(--dsw-alias-interactive-bg-hover); }
.ssh-group-tools { display: inline-flex; align-items: center; gap: 4px; }
.ssh-group-confirm { display: flex; flex-wrap: wrap; align-items: center; gap: 4px;
  margin-bottom: 8px; font-size: 12px; color: var(--dsw-alias-label-secondary); }
.ssh-group-empty { margin: 0 0 8px; font-size: 12px; color: var(--dsw-alias-label-tertiary); }
.ssh-group-rename { display: flex; align-items: center; gap: 4px; }

.ssh-list { display: flex; flex-direction: column; gap: 10px; margin: 0; padding: 0; list-style: none; }
.ssh-row { display: flex; align-items: flex-start; gap: 16px; padding: 14px 16px;
  border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l1);
  border-radius: var(--dsw-radius-md, 12px); background: var(--dsw-alias-card-fill); }
.ssh-row:hover { border-color: var(--dsw-alias-border-l2); }
.ssh-row-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; flex: 1; }
.ssh-row-head { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.ssh-row-name { font-size: 14px; font-weight: 500; }
.ssh-copy-wrap { display: inline-flex; }
.ssh-row-address { font-size: 13px; color: var(--dsw-alias-label-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }
.ssh-row-note { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.ssh-row-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
.ssh-confirm-text { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.ssh-badge { font-size: 11px; line-height: 16px; padding: 0 7px; border-radius: 999px;
  border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l3);
  color: var(--dsw-alias-label-secondary); background: transparent; white-space: nowrap; }
.ssh-badge--pinned { color: var(--dsw-alias-state-success-primary);
  border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary) 35%, transparent); }
.ssh-status { font-size: 12px; }
.ssh-status--idle { color: var(--dsw-alias-label-secondary); }
.ssh-status--ok { color: var(--dsw-alias-state-success-primary); }
.ssh-status--error { color: var(--dsw-alias-state-error-primary); }
.ssh-status-time { color: var(--dsw-alias-label-secondary); }

.ssh-notice { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; margin: 0 0 16px;
  padding: 8px 12px; border-radius: var(--dsw-radius-md, 12px); font-size: 13px;
  border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l1);
  background: var(--dsw-alias-card-fill); }
.ssh-notice--ok { border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary) 45%, transparent);
  color: var(--dsw-alias-state-success-primary); }
.ssh-notice--error { border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary) 45%, transparent);
  color: var(--dsw-alias-state-error-primary); }

.ssh-empty { display: flex; flex-direction: column; gap: 6px; align-items: flex-start;
  padding: 24px; margin-top: 4px; border: 1px dashed var(--dsw-alias-border-l3);
  border-radius: var(--dsw-radius-lg, 16px); }
.ssh-empty-title { font-size: 14px; font-weight: 500; }
.ssh-empty-body { font-size: 13px; color: var(--dsw-alias-label-secondary); max-width: 60ch; }
.ssh-loading { font-size: 13px; color: var(--dsw-alias-label-secondary); }

/* Composer tool-row button: the shell's "+" is a 28px round selector-fill
   control; this one matches it so the row reads as one set of actions. */
.ssh-chat-btn { display: grid; place-items: center; flex: none; width: 28px; height: 28px;
  padding: 0; border: none; border-radius: 999px; corner-shape: round;
  background: var(--dsw-specific-selector); color: var(--dsw-alias-label-primary); cursor: pointer; }
@media (hover: hover) {
  .ssh-chat-btn:hover { background: var(--dsw-alias-interactive-bg-hover-solid,
    var(--dsw-alias-interactive-bg-hover)); }
}
.ssh-chat-btn:focus-visible {
  outline: 2px solid var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary));
  outline-offset: 2px;
}
.ssh-chat-btn--open { background: var(--dsw-alias-interactive-bg-active); }

/* The picker rides the composer overlay anchor (its own seat), opening upward
   at the card's width exactly like the shell's slash menu. The fill is the
   opaque elevated layer, never the translucent menu token, so nothing shows
   through and it stays readable over the transcript. */
.ssh-popup { position: absolute; bottom: calc(100% + 4px); left: 0; right: 0;
  z-index: 100; box-sizing: border-box;
  display: flex; flex-direction: column; max-height: 420px; padding: 4px;
  border-radius: var(--dsw-radius-lg);
  background: var(--dsw-alias-bg-layer-1);
  border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l2);
  box-shadow: var(--dsw-elevation-panel);
  color: var(--dsw-alias-label-primary); font-size: 13px; line-height: 20px;
  pointer-events: auto; overflow: hidden; }
.ssh-popup-head { display: flex; align-items: center; gap: 8px; padding: 4px 8px 2px; flex: none; }
.ssh-popup-title { flex: 1; color: var(--dsw-alias-label-tertiary); font-size: 11px;
  font-weight: 500; line-height: 16px; }
.ssh-popup-clear { width: 20px; height: 20px; padding: 0; border: none; border-radius: 999px;
  background: transparent; color: var(--dsw-alias-label-tertiary); font-size: 14px;
  line-height: 18px; cursor: pointer; }
@media (hover: hover) {
  .ssh-popup-clear:hover { background: var(--dsw-alias-interactive-bg-hover);
    color: var(--dsw-alias-label-primary); }
}
.ssh-popup-body { display: flex; flex-direction: column; min-height: 0; }
.ssh-popup-search { box-sizing: border-box; height: 30px; margin: 2px 4px 4px; padding: 0 8px;
  font: inherit; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-primary);
  background: var(--dsw-alias-bg-base);
  border: var(--dsh-hairline-width, 0.5px) solid var(--dsw-alias-border-l4);
  border-radius: var(--dsw-radius-sm, 8px); }
.ssh-popup-search::placeholder { color: var(--dsw-alias-label-tertiary); }
.ssh-popup-search:focus { outline: none;
  border-color: var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary)); }
.ssh-popup-list { display: flex; flex-direction: column; min-height: 0; overflow-y: auto;
  scrollbar-gutter: stable; --dsh-scrollbar-thumb: var(--dsw-alias-scrollbar-bg-l2);
  --dsh-scrollbar-thumb-hover: var(--dsw-alias-scrollbar-hover-l2); }
.ssh-popup-group + .ssh-popup-group { margin-top: 2px; }
.ssh-popup-group-name { padding: 5px 8px 2px; color: var(--dsw-alias-label-tertiary);
  font-size: 11px; font-weight: 500; line-height: 16px; }
.ssh-popup-row { display: flex; align-items: center; gap: 8px; width: 100%; box-sizing: border-box;
  min-height: 34px; padding: 6px 8px; border: none; border-radius: var(--dsw-radius-md);
  background: transparent; color: var(--dsw-alias-label-primary); font: inherit; font-size: 13px;
  line-height: 20px; text-align: left; cursor: pointer; }
@media (hover: hover) {
  .ssh-popup-row:hover { background: var(--dsw-alias-interactive-bg-hover); }
}
.ssh-popup-row:focus-visible {
  outline: 2px solid var(--dsw-alias-state-business-primary, var(--dsw-alias-brand-primary));
  outline-offset: -2px;
}
.ssh-popup-row-name { font-weight: 500; white-space: nowrap; }
.ssh-popup-row-meta { flex: none; color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ssh-popup-row-note { min-width: 0; margin-left: auto; overflow: hidden; text-overflow: ellipsis;
  white-space: nowrap; color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ssh-popup-hint { margin: 0; padding: 6px 8px; color: var(--dsw-alias-label-tertiary);
  font-size: 12px; line-height: 18px; }
.ssh-popup-notice { padding: 2px 8px 6px; color: var(--dsw-alias-state-success-primary);
  font-size: 11px; line-height: 16px; }

@media (max-width: 720px) {
  .ssh-row { flex-direction: column; align-items: stretch; }
  .ssh-row-actions { justify-content: flex-start; }
  .ssh-field--grow { grid-column: 1 / -1; }
  .ssh-popup { max-height: 300px; }
}
`

    return {
      // Only real Client services here: an unknown inject key parks the plugin
      // forever, and the panel's seats silently disappear with it.
      inject: ['slots', 'locale'],
      apply,
    }
  },
})
