/* IPvX — a conceptual walk-through. All labels and geometry are local. */
(() => {
  "use strict";
  function mount() {
    const host = document.querySelector("div[data-ipvx-city]");
    if (!host || host.dataset.cityReady) return;
    const lang = document.documentElement.lang.toLowerCase().split("-")[0];
    const column = ["ru", "en", "de", "es"].indexOf(lang);
    const t = (ru, en, de, es) => [ru, en, de, es][column] || en;
    const ns = "http://www.w3.org/2000/svg";
    const tag = (name, attrs = {}, ...items) => {
      const node = document.createElement(name);
      for (const [k,v] of Object.entries(attrs)) node.setAttribute(k, v);
      node.append(...items);
      return node;
    };
    const part = (key, ...items) => tag("div", {class: "ix-"+key}, ...items);
    const button = (attrs, text) => tag("button", {type:"button", ...attrs}, text);
    const option = (value, label) => tag("option", {value}, label);
    const names = {
      site: t("Сайт","Website","Website","Sitio web"),
      mail: t("Почта","Mail","Post","Correo"),
      agent: t("Агенты","Agents","Agenten","Agentes"),
      registry: t("Реестр","Registry","Register","Registro")
    };
    const scenario = Object.entries(names).map(([key,name]) => button({"data-ix":key},name));
    const head = part("head",
      part("title", t("Модель сети двух организаций","Network model for two organizations",
                      "Netzmodell für zwei Organisationen","Modelo de red para dos organizaciones")),
      tag("div", {class:"ix-tabs",role:"group","aria-label":t("Сценарий","Scenario","Szenario","Escenario")}, ...scenario));
    const map = document.createElementNS(ns,"svg");
    map.setAttribute("class","ix-map");
    map.setAttribute("role","img");
    const key = (kind, label) => tag("span", {}, tag("b", {class:"ix-"+kind}), label);
    const scene = part("scene", map, part("key",
      key("data",t("Данные","Data","Daten","Datos")),
      key("proof",t("Проверка","Verification","Prüfung","Verificación")),
      key("off",t("Другие связи","Other links","Weitere Wege","Otros enlaces")),
      key("denied",t("Остановка","Stopped","Stopp","Bloqueo"))));
    const stage = part("stage"), title = part("flow"), note = part("detail");
    const live = tag("div", {class:"ix-note","aria-live":"polite","aria-atomic":"true"}, stage, title, note);
    const slider = tag("input", {type:"range",min:"0",step:"1",value:"0",
      "aria-label":t("Шаг обмена","Exchange step","Schritt","Paso del intercambio")});
    const play = button({"data-ix-play":""},"");
    const next = button({"data-ix-next":""},t("Далее","Next","Weiter","Siguiente")+" →");
    const pathBox = tag("select", {"data-ix-path":""},
      option("normal",t("Оба доступны","Both available","Beide verfügbar","Ambos disponibles")),
      option("spare",t("R1 отключён","R1 offline","R1 ausgefallen","R1 desconectado")),
      option("none",t("Оба отключены","Both offline","Beide ausgefallen","Ambos desconectados")));
    const during = option("during",t("Отзыв перед повтором","Revoked before retry","Entzug vor Wiederholung","Revocar antes del reintento"));
    const trustBox = tag("select", {"data-ix-trust":""},
      option("local",t("Локальная цепочка","Local chain","Lokale Blockchain","Cadena local")),
      option("eth",t("Ethereum через посредников","Ethereum via providers","Ethereum über Anbieter","Ethereum vía proveedores")),
      option("stale",t("Устаревшие данные Ethereum","Stale Ethereum data","Veraltete Ethereum-Daten","Datos de Ethereum caducados")),
      option("revoked",t("Разрешение отозвано","Permission revoked","Erlaubnis entzogen","Permiso revocado")), during);
    const boundary = part("boundary");
    const panel = part("panel",live,part("track",slider,part("toolbar",play,next)),
      part("options",
        tag("label", {}, t("Маршрутизаторы","Routers","Router","Enrutadores"), pathBox),
        tag("label", {}, t("Реестр и разрешения","Registry and permissions","Register und Rechte","Registro y permisos"), trustBox)),
      boundary);
    host.replaceChildren(head,part("layout",scene,panel));
    host.dataset.cityReady = "true";

    const state = {action:"site", path:"normal", trust:"local", step:0};
    let steps, timer, playing = false;
    const buyer = t("Покупатель","Buyer","Käufer","Comprador");
    const supplier = t("Поставщик","Supplier","Anbieter","Proveedor");
    const browser = t("Браузер","Browser","Browser","Navegador");
    const post = t("Почта","Mail","Post","Correo");
    const customer = t("Клиент","Client","Client","Cliente");
    const check = t("Проверка","Proofs","Prüfung","Pruebas");
    const remote = () => state.trust === "eth" || state.trust === "stale";

    function build() {
      const {action,path,trust} = state;
      const mail = action === "mail", agent = action === "agent", registry = action === "registry";
      const stale = trust === "stale", revoked = trust === "revoked";
      const dispute = agent && trust === "during";
      const r = path === "normal" ? "p" : "s", via = r === "p" ? "R1" : "R2";
      const a = agent ? "i" : mail ? "o" : "a", b = agent ? "j" : mail ? "m" : "b";
      const route = [a,"x",r,"y",b], reply = route.slice().reverse();
      const proof = [a,"x","v"], back = proof.slice().reverse();
      const list = [];
      const add = (title,detail,ids,kind=1,stop="") => list.push({title,detail,ids,kind,stop});
      const wait = mail ? t(" Письмо ждёт в очереди."," The message stays queued.",
                            " Die Nachricht bleibt in der Warteschlange."," El mensaje sigue en cola.") : "";
      const noPath = t("Нет пути между организациями","No path between organizations",
                       "Kein Weg zwischen den Organisationen","Sin ruta entre las organizaciones");
      const noLink = t("Оба маршрутизатора отключены. Обхода через IP нет.",
                       "Both routers are offline. There is no IP fallback.",
                       "Beide Router sind aus. Es gibt keinen Ersatzweg über IP.",
                       "Ambos enrutadores están desconectados. No hay alternativa por IP.") + wait;
      const denied = t("Сеанс не открывается","Session blocked","Sitzung gesperrt","Sesión bloqueada");
      const why = stale
        ? t("Доказательство устарело. Автоматического перехода на местный реестр нет.",
            "The proof expired. There is no automatic switch to the local registry.",
            "Der Nachweis ist abgelaufen. Kein automatischer Wechsel zum lokalen Register.",
            "La prueba caducó. No se cambia automáticamente al registro local.")
        : t("Для обмена нужны оба направления. Одно разрешение отозвано.",
            "Both directions need permission. One grant was revoked.",
            "Beide Richtungen brauchen eine Erlaubnis. Eine wurde entzogen.",
            "Se necesita permiso en ambos sentidos. Uno se ha revocado.");
      if (stale || revoked) add(denied,why,back,2,a);
      else if (registry) add((remote() ? "Ethereum" : names.registry)+" → "+customer,
        remote() ? t("Посредники передают доказательства. Лёгкий клиент проверяет их сам.",
                     "Providers relay proofs. The light client checks them locally.",
                     "Anbieter leiten Nachweise weiter. Der Light Client prüft sie selbst.",
                     "Los proveedores envían pruebas. El cliente ligero las comprueba.")
                 : t("Два валидатора хранят блоки. Лёгкий клиент проверяет отдельную запись.",
                     "Two validators keep the blocks. A light client verifies a single record.",
                     "Zwei Validatoren speichern die Blöcke. Der Light Client prüft einen Eintrag.",
                     "Dos validadores guardan los bloques. El cliente ligero verifica una entrada."), ["l","v","x","a"],2);
      else if (path === "none") add(noPath, noLink, [a,"x"],1,"x");
      else if (dispute) add(t("Потеря квитанции и отзыв","Lost receipt and revocation","Quittung verloren, Recht entzogen","Acuse perdido y revocación"),
        t("До повтора узел X узнаёт об отзыве.","X learns of the revocation before the retry.",
          "X erfährt vor dem zweiten Versuch vom Entzug.","X conoce la revocación antes del reintento."),route);
      else add(names[action]+t(" через "," via "," über "," vía ")+via,
        [agent ? buyer : mail ? post+" A" : browser, "X",via,"Y",agent ? supplier : mail ? post+" B" : names.site].join(" → "),route);

      if (mail) add(t("Письмо в исходящей очереди","Mail queued for delivery","Nachricht im Postausgang","Mensaje en cola de salida"),
        [customer+" A","X",post+" A"].join(" → "),["a","x","o"]);
      if (action === "site") {
        add(t("Браузер запрашивает имя","Browser requests a name","Browser fragt den Namen ab","El navegador consulta el nombre"),
          t("В этой модели локальная служба имён IRS работает без DNS.",
            "In this model a local IRS name service works without DNS.",
            "In diesem Modell arbeitet der lokale Namensdienst IRS ohne DNS.",
            "En este modelo el servicio de nombres IRS funciona localmente sin DNS."),["a","n"],2);
        add(t("Имя связано с узлом","Name mapped to a node","Name einem Knoten zugeordnet","Nombre vinculado a un nodo"),
          t("Клиент проверяет привязку имени к идентификатору сайта.",
            "The client checks the binding between the name and the site identifier.",
            "Der Client prüft die Zuordnung von Name und Website-Kennung.",
            "El cliente comprueba que el nombre corresponde al identificador del sitio."),["n","a"],2);
      }
      add(t("Запрос доказательства","Request for proof","Nachweis anfordern","Solicitud de prueba"),
        t("Начальная точка доверия задана заранее. Сеанс данных ещё не открыт.",
          "A trust anchor is already in place. The data session has not started yet.",
          "Der Vertrauensanker ist vorgegeben. Die Datensitzung ist noch nicht offen.",
          "La raíz de confianza ya está definida. La sesión de datos aún no se ha abierto."),proof,2);
      if (stale) add(t("Нет свежей записи","No fresh record","Kein aktueller Eintrag","Sin datos recientes"),
        t("Связь с Ethereum прервана. Сохранённая запись просрочена.",
          "Ethereum is unreachable and the cached record has expired.",
          "Ethereum ist nicht erreichbar. Der gespeicherte Eintrag ist abgelaufen.",
          "Ethereum no responde y la entrada local ha caducado."),["v","l"],2,"l");
      else if (remote()) add(t("Обновление Ethereum","Ethereum update","Aktualisierung aus Ethereum","Actualización de Ethereum"),
        t("Внешний поставщик использует IP. Внутри сети доказательства идут по IPvX.",
          "The outside provider uses IP. Inside the network proofs travel over IPvX.",
          "Der externe Anbieter nutzt IP. Im Netz laufen die Nachweise über IPvX.",
          "El proveedor externo usa IP. Dentro de la red las pruebas viajan por IPvX."),["l","v"],2);
      else add(revoked ? t("H3 · отзыв","H3 · revocation","H3 · Entzug","H3 · revocación")
                       : t("H1 и H2 · две подписи","H1 and H2 · two signatures","H1 und H2 · zwei Signaturen","H1 y H2 · dos firmas"),
        t("В примере H1 регистрирует узлы, H2 задаёт разрешения. Полные копии хранят валидаторы.",
          "Here H1 registers nodes and H2 grants permissions. Validators store full copies.",
          "Hier registriert H1 die Knoten und H2 vergibt Rechte. Validatoren speichern alle Blöcke.",
          "En el ejemplo H1 registra nodos y H2 concede permisos. Los validadores guardan todos los bloques."),["l","v"],2);
      if (stale || revoked) {
        add(denied+" · "+t("до HELLO","before HELLO","vor HELLO","antes de HELLO"),why+wait,back,2,a);
        return list;
      }
      add(t("Допуск проверен","Permission checked","Zugang geprüft","Permiso verificado"),
        remote() ? t("Лёгкий клиент проверяет заголовок, контракт и доказательство записи.",
                     "The light client checks the header, contract and record proof.",
                     "Der Light Client prüft Header, Vertrag und Eintragsnachweis.",
                     "El cliente ligero comprueba la cabecera, el contrato y la prueba de la entrada.")
                 : t("Обе стороны проверяют подписи, срок, роли, класс, размер и стоимость.",
                     "Both sides check signatures, validity, roles, class, size and cost.",
                     "Beide Seiten prüfen Signaturen, Gültigkeit, Rollen, Klasse, Größe und Kosten.",
                     "Ambas partes verifican firmas, vigencia, roles, clase, tamaño y coste."),back,2);
      if (registry) return list;
      if (path === "none") {
        add(noPath, noLink, [a,"x"],1,"x");
        return list;
      }
      add(t("Сеансы между соседями","Sessions between neighbors","Sitzungen zwischen Nachbarn","Sesiones entre vecinos"),
        "HELLO → CHALLENGE → CONFIRM · "+via+(r==="s"?t(" (резерв)"," (backup)"," (Ersatzweg)"," (reserva)"):""),route,2);
      if (mail) {
        add(t("Передача между службами","Mail server handoff","Übergabe zwischen Mailservern","Entrega entre servidores"),
          t("Обе службы сохраняют идентификатор письма.","Both services keep the same message ID.",
            "Beide Dienste behalten die Nachrichtenkennung bei.","Ambos servicios conservan el identificador del mensaje."),route);
        add(t("Сервер B подтвердил запись","Server B confirms storage","Server B bestätigt die Speicherung","B confirma el almacenamiento"),
          t("Сервер A снимает письмо с очереди после подтверждения от B.",
            "Server A removes the message from its queue after B confirms storage.",
            "Nach der Bestätigung von B entfernt A die Nachricht aus der Warteschlange.",
            "Tras la confirmación de B, A retira el mensaje de la cola."),reply);
        add(t("Получатель забрал письмо","Recipient retrieves the message","Empfänger ruft die Nachricht ab","El destinatario recoge el mensaje"),
          t("Получение письма не доказывает, что его прочитали.","Retrieval does not prove that the message was read.",
            "Der Abruf ist keine Lesebestätigung.","La entrega no demuestra que se haya leído."),["m","y","b"]);
      } else if (agent) {
        add(t("Поставщик получил запрос цены","Supplier receives a price request","Anbieter erhält eine Preisanfrage","El proveedor recibe una consulta de precio"),
          t("Подписанный DATA с идентификатором операции.","Signed DATA carries the operation ID.",
            "Ein signiertes DATA-Paket enthält die Vorgangskennung.","El paquete DATA firmado lleva el identificador de operación."),route);
        add(t("Квитанция потеряна","Receipt lost","Quittung verloren","Acuse perdido"),
          t("У поставщика есть запись приёма. Покупатель не получил подтверждение.",
            "The supplier logged delivery. The buyer has no receipt.",
            "Der Anbieter hat den Empfang protokolliert. Dem Käufer fehlt die Quittung.",
            "El proveedor registró la entrega. El comprador no recibió el acuse."),[b,"y",r],1,r);
        if (dispute) {
          add(t("Владелец отозвал разрешение","Owner revokes permission","Inhaber entzieht die Erlaubnis","El titular revoca el permiso"),
            t("H3 · Валидаторы подтвердили отзыв после первого запроса.",
              "H3 · Validators confirm revocation after the first request.",
              "H3 · Nach der ersten Anfrage bestätigen die Validatoren den Entzug.",
              "H3 · Los validadores confirman la revocación tras la primera consulta."),["l","v"],2);
          add(t("Узел X получил обновление","X receives the update","X erhält die Aktualisierung","X recibe la actualización"),
            t("X проверил доказательство H3. Покупатель ещё видит H2.",
              "X verifies the H3 proof while the buyer still sees H2.",
              "X prüft den Nachweis für H3. Der Käufer sieht noch H2.",
              "X comprueba la prueba de H3. El comprador aún ve H2."),["v","x"],2);
          add(t("Повтор остановлен до R2","Retry stopped before R2","Wiederholung vor R2 gestoppt","Reintento bloqueado antes de R2"),
            t("У поставщика одна запись о приёме по H2. Узел X отказал по H3. Ответа с ценой нет.",
              "The supplier logged one request at H2. X blocks the retry at H3. No price arrives.",
              "Der Anbieter verzeichnet eine Anfrage bei H2. X sperrt den zweiten Versuch bei H3. Kein Preis kommt an.",
              "El proveedor registró una consulta en H2. X deniega el reintento en H3. No llega el precio."),[a,"x"],1,"x");
        } else {
          const retry = [a,"x","s","y",b];
          add(t("Повтор через R2","Retry via R2","Neuer Versuch über R2","Reintento por R2"),
            t("Поставщик узнаёт идентификатор операции и не обрабатывает запрос дважды.",
              "The supplier recognizes the operation ID and skips duplicate processing.",
              "Der Anbieter erkennt die Vorgangskennung und bearbeitet die Anfrage nur einmal.",
              "El proveedor reconoce la operación y evita procesarla dos veces."),retry);
          add(t("Цена получена","Price received","Preis erhalten","Precio recibido"),
            t("Поставщик передаёт подписанный ответ отдельным пакетом DATA.",
              "The supplier sends a signed reply in a separate DATA packet.",
              "Der Anbieter sendet die signierte Antwort in einem eigenen DATA-Paket.",
              "El proveedor envía una respuesta firmada en otro paquete DATA."),retry.slice().reverse());
          add(t("Ответ подтверждён","Reply acknowledged","Antwort bestätigt","Respuesta confirmada"),
            t("Квитанция сети привязана к ответу. Заказ не оформлен.",
              "The network receipt is bound to the reply. No order has been placed.",
              "Die Netzquittung gehört zur Antwort. Es wurde nichts bestellt.",
              "El acuse de red corresponde a la respuesta. No se realizó un pedido."),retry);
        }
      } else {
        add(t("Запрос страницы","Page request","Seitenanfrage","Solicitud de página"),
          [browser,"X",via,"Y",names.site].join(" → "),route);
        add(t("Сервер вернул страницу","Server returns the page","Server liefert die Seite","El servidor envía la página"),
          t("Содержимое идёт по обратному пути.","The content takes the reverse path.",
            "Der Inhalt nimmt den Rückweg.","El contenido sigue la ruta inversa."),reply);
        add(t("Страница получена","Page received","Seite empfangen","Página recibida"),
          t("Клиент проверяет содержимое и передаёт серверу квитанцию доставки.",
            "The client checks the content and sends a delivery receipt to the server.",
            "Der Client prüft den Inhalt und sendet dem Server eine Empfangsquittung.",
            "El cliente comprueba el contenido y envía el acuse al servidor."),route);
      }
      return list;
    }

    // Isometric illustrations from the local network model. The drawings use
    // fixed geometry and localized labels only. No user or network markup.
    const bg="var(--back)", fg="var(--ix-ink)", c1="var(--v1)", c2="var(--v2)";
    const red="var(--deny)", wire="var(--wire)", edge="var(--edge)", face="var(--face)", depth="var(--depth)";
    const tint=(c,n)=>"color-mix(in srgb,"+c+" "+n+"%,var(--back))";
    function shape(d,fill=bg,stroke=edge,width=1){
      return '<path d="'+d+'" fill="'+fill+'" stroke="'+stroke+'" stroke-width="'+width+'"/>';
    }
    function line(d,stroke=edge,w=1){return shape(d,'none',stroke,w)}
    function dot(x,y,r,c){return '<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>'}
    function g(x,y,s,body){return '<g transform="translate('+x+' '+y+') scale('+s+')">'+body+'</g>'}
    function faceOn(x,y,body){return '<g transform="matrix(1 .26 0 1 '+x+' '+y+')">'+body+'</g>'}
    function box(w,h,d,c){
      const v=w*.26, u=d*.5;
      return shape('M0 0l'+d+' '+(-u)+' '+w+' '+v+' '+(-d)+' '+u+'Z',tint(c,12))+
      shape('M'+w+' '+v+'l'+d+' '+(-u)+'v'+h+'l'+(-d)+' '+u+'Z',tint(c,24))+
      shape('M0 0l'+w+' '+v+'v'+h+'l'+(-w)+' '+(-v)+'Z',bg)
    }
    function rack(c,units=3){
      let b=box(24,units*10+4,13,c);
      for(let j=0;j<units;j++) b+=faceOn(0,0,'<g transform="translate(2 '+(j*10+3)+')">'+shape('M0 0h20v7H0Z',j===0?tint(c,20):face,wire,.8)+line('M3 3.5h8',edge,1.3)+dot(16.6,3.5,1.4,c)+'</g>');
      return b;
    }
    function screen(c,kind){
      let b=box(44,30,4,c)+faceOn(0,0,shape('M3 3H41V26H3Z',tint(c,9),wire,.7)+line('M3 8H41',wire)+dot(6,5.5,1,c)+dot(9,5.5,1,edge)+
       (kind==='letter'?shape('M11 11H33V23H11Z',bg,c)+line('M11 11L22 18L33 11',c,1.3):
       kind==='agent'?line('M16 17L22 12L29 17L22 22ZM16 17H29',c)+dot(16,17,2,c)+dot(22,12,2,c)+dot(29,17,2,c)+dot(22,22,2,c):
       shape('M7 11H19V23H7Z',tint(c,35),'none')+line('M23 12H37M23 17H34M23 22H30',c,1.4)));
      b+=shape('M0 30l44 11.44 -12 7 -44 -11.44Z',face)+shape('M-12 37l44 11.44 0 2 -44 -11.44Z',depth)+line('M1 33L33 41.3M-3 35L29 43.3',wire);
      return b;
    }
    function envelope(c){
      return box(32,21,3,c)+faceOn(0,0,line('M0 0L16 12L32 0 M0 21L11 9M32 21L21 9',c,1.5))
    }
    function router(c,dead,small){
      const w=small?29:44,d=small?13:19;
      let b=box(w,13,d,c);
      for(let i=0;i<(small?3:5);i++) b+=faceOn(0,0,'<g transform="translate('+(3+i*8)+' 4)">'+shape('M0 0h5v5H0Z',i<2?c:depth,edge,.7)+'</g>');
      b+='<g transform="matrix(1 .26 -1 .5 '+(w*.5+d*.5)+' '+(w*.13-d*.25)+')">'+line('M-9 0H9M5 -3L9 0L5 3M-5 -3L-9 0L-5 3',c,1.3)+'</g>';
      if(dead) b+=dot(w+d-3,-2,9,bg)+line('M'+(w+d-7)+' -6l8 8m-8 0l8 -8',red,2);
      return b
    }
    function icon(id,c,dead,remote){
      const mail=state.action==='mail', agent=state.action==='agent';
      if(id==='x'||id==='y')return g(-21,-7,1,router(c,false,true));
      if(id==='p'||id==='s')return g(-31,-8,1,router(c,dead,false));
      if(id==='n')return g(-32,-12,.86,rack(c,3))+g(-3,-23,.93,rack(c,3))+g(1,1,1,dot(0,0,10,bg)+'<circle r="9" stroke="'+c+'" stroke-width="1.8" fill="none"/>'+line('M7 7L15 15',c,2.4));
      if(id==='l')return g(-5,-21,1,rack(c,4))+g(-36,-12,.9,rack(c,3))+(remote?g(3,5,1,shape('M0 -16L10 0L0 6L-10 0Z',tint(c,25),c)+shape('M0 9L10 3L0 16L-10 3Z',c,c)+line('M0 -16V5',c)):g(0,2,1.1,shape('M-11 -7L0 -11L11 -7V1Q10 10 0 15Q-10 10 -11 1Z',bg,c)+line('M-6 1L-1 6L6 -3',c,2)));
      if(id==='v')return g(-34,-11,.82,rack(c,3))+g(-9,-16,.83,rack(c,3))+g(13,2,.9,box(20,25,2,c)+faceOn(0,0,line('M4 5H16M4 9H12',edge)+line('M4 16L8 20L16 12',c,2)));
      if(id==='o'||id==='m')return g(-31,-15,.9,rack(c,3))+g(-5,-21,.89,rack(c,3))+g(-10,1,.97,envelope(c));
      if(id==='a'||(id==='b'&&mail))return g(-19,-24,.66,screen(c,'web'))+g(8,-18,.61,screen(c,'web'))+g(-34,-10,.85,screen(c,mail?'letter':'web'));
      if(id==='b')return g(-12,-27,1,rack(c,4))+g(8,-14,.86,rack(c,3))+g(-29,-4,.71,screen(c,'web'));
      return g(-10,-19,.83,rack(c,3))+g(-28,-7,.76,screen(c,'agent'))+g(25,2,.95,shape('M0 -9L10 -4V7L0 12L-10 7V-4Z',bg,c)+dot(-3,1,1.5,c)+dot(3,1,1.5,c)+line('M-4 6H4',c));
    }
    function draw(){
      const w=Math.max(255,Math.floor(map.getBoundingClientRect().width||host.clientWidth||620));
      const compact=w<500, tiny=w<380, k=Math.min(1.19,w/578), h=compact?393:441;
      const top=compact?56:64, mid=compact?238:270, gap=compact?98:107;
      const xa=w*(tiny ? .148 : .132), xx=w*.305, center=w*.5, xr=w-xa, xy=w-xx;
      const remote=state.trust==='eth'||state.trust==='stale', mail=state.action==='mail', agent=state.action==='agent';
      const nodes={
        n:[xa,top, tiny?'IRS':t('Имена IRS','IRS names','IRS-Namen','Nombres IRS')],
        v:[center,top,tiny?check:t('Доказательства','Proofs','Nachweise','Pruebas')],
        l:[xr,top,remote?'Ethereum':compact?names.registry:names.registry+' · 2/2'],
        a:[xa,mid-gap,mail?customer+' A':browser],p:[center,mid-gap,'R1'],b:[xr,mid-gap,mail?customer+' B':names.site],
        o:[xa,mid,post+' A'],x:[xx,mid,'X'],y:[xy,mid,'Y'],m:[xr,mid,post+' B'],
        i:[xa,mid+gap,agent&&!tiny?buyer:t('Агент A','Agent A','Agent A','Agente A')],
        s:[center,mid+gap,'R2'],j:[xr,mid+gap,agent&&!tiny?supplier:t('Агент B','Agent B','Agent B','Agente B')]
      };
      const item=steps[state.step], used=new Set(item.ids), activeColor=item.kind===2?c2:c1;
      const isDead=id=>(id==='p'&&state.path!=='normal')||(id==='s'&&state.path==='none');
      const header=['n','v','l'];
      const edges=['an','nv','vl','xv','yv','ax','ox','ix','xp','xs','py','sy','yb','ym','yj'];
      const points=(a,b)=>{
        let [x1,y1]=nodes[a],[x2,y2]=nodes[b];
        let dx=Math.sign(x2-x1),dy=Math.sign(y2-y1);
        const clip=id=>((id==='x'||id==='y')?21:(id==='p'||id==='s')?32:38)*k+(compact?4:8);
        let ax=x1+dx*clip(a), bx=x2-dx*clip(b);
        if(x1===x2){
          const z=y1+dy*(28*k+5), t=y2-dy*(28*k+5);
          return 'M'+x1+' '+z+'V'+t
        }
        if(y1===y2)return 'M'+ax+' '+y1+'H'+bx;
        if(a==='v'||b==='v'){
          const start=a==='v';
          const u=start?x2:x1,z=mid-18*k-4,d=center+Math.sign(u-center)*(30*k+6),t=top+15*k;
          const helper= (x,y)=>x+' '+y;
          return start?'M'+helper(d,t)+' C'+helper(u,t+26)+' '+helper(u,z-70)+' '+helper(u,z):
            'M'+helper(u,z)+' C'+helper(u,z-70)+' '+helper(u,t+26)+' '+helper(d,t);
        }
        const aSmall=a==='x'||a==='y', bSmall=b==='x'||b==='y';
        let sy=y1+(aSmall?dy*6:0),ey=y2-(bSmall?dy*6:0);
        if(aSmall)ax=x1+dx*(17*k+(tiny?2:5));
        if(bSmall)bx=x2-dx*(17*k+(tiny?2:5));
        const bend=(bx-ax)*.65;
        return 'M'+ax+' '+sy+' C'+(ax+bend)+' '+sy+' '+(bx-bend)+' '+ey+' '+bx+' '+ey;
      };
      const font=compact?12:15, bgMark=tint(fg,5);
      let body='<defs><marker id="ix-city-arrow" orient="auto" markerUnits="userSpaceOnUse" refX="8" refY="5" markerWidth="10" markerHeight="10">'+line('M1 1L8 5L1 9',activeColor,1.7)+'</marker></defs>';
      body+=line('M0 '+(top+gap*.45)+'H'+w, bgMark,1);
      const active=[];
      for(let i=1;i<item.ids.length;i++)active.push(item.ids[i-1]+item.ids[i]);
      for(const e of edges){
        const [a,b]=e;
        if(active.includes(e)||active.includes(b+a))continue;
        const cut=isDead(a)||isDead(b)||(state.trust==='stale'&&e==='vl');
        body+='<path d="'+points(a,b)+'" class="ix-route" stroke="'+(cut?tint(red,46):wire)+'" stroke-width="1.35" stroke-dasharray="'+(cut?'2 6':header.includes(a)||header.includes(b)?'4 4':'none')+'"/>';
      }
      for(let i=0;i<active.length;i++){
        const e=active[i],path=points(e[0],e[1]);
        body+='<path class="ix-route" d="'+path+'" stroke="'+activeColor+'" stroke-width="'+(compact?2.1:2.55)+'" stroke-dasharray="'+(item.kind===2?'5 4':'none')+'" marker-end="url(#ix-city-arrow)"/>';
        if(state.step>0 && !reduced.matches){
           const dur=2.3/active.length;
           body+='<circle r="4.3" fill="'+activeColor+'" stroke="'+bg+'" stroke-width="1.5" opacity="0"><animateMotion path="'+path+'" dur="'+dur+'s" begin="'+(dur*i)+'s"/><animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.06;0.93;1" begin="'+(dur*i)+'s" dur="'+dur+'s"/></circle>';
        }
      }
      for(const [id,[x,y,name]] of Object.entries(nodes)){
        const stop=id===item.stop, off=isDead(id), selected=used.has(id), c=stop||off?red:selected?activeColor:header.includes(id)?c2:edge;
      const labelY=header.includes(id)?y-33*k-6:y+(id==='x'||id==='y'?21:35)*k+12;
        const status=off?' ×':stop?' ×':'';
        if(selected){
          let rad=(id==='x'||id==='y'?23:41)*k;
          body+='<ellipse cx="'+x+'" cy="'+(y+11*k)+'" rx="'+rad+'" ry="'+(11*k)+'" fill="'+tint(c,14)+'"/>';
        }
        body+='<g class="ix-objects">'+g(x,y,k,icon(id,c,off,remote))+'</g>';
        body+='<text x="'+x+'" y="'+labelY+'" class="ix-plane" font-size="'+font+'" fill="'+(off||stop?red:selected?fg:'var(--dim)')+'" font-weight="'+(selected?600:500)+'">'+name+status+'</text>';
      }
      map.setAttribute('viewBox','0 0 '+w+' '+h);
      map.setAttribute('height',h);
      map.setAttribute('aria-label',item.title+'. '+item.ids.map(id=>nodes[id][2]).join(' → ')+'. '+item.detail);
      const artwork=new DOMParser().parseFromString('<svg xmlns="'+ns+'">'+body+'</svg>','image/svg+xml');
      map.replaceChildren(...artwork.documentElement.childNodes);
      if(typeof map.setCurrentTime==='function') map.setCurrentTime(0);
    }

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    function render() {
      during.disabled = during.hidden = state.action !== "agent";
      if (during.disabled && state.trust === "during") state.trust = "local";
      pathBox.disabled = state.action === "registry";
      steps = build();
      const last = steps.length - 1;
      const item = steps[state.step];
      for (const el of scenario) el.setAttribute("aria-pressed", String(el.dataset.ix === state.action));
      pathBox.value = state.path;
      trustBox.value = state.trust;
      slider.max = last;
      slider.value = state.step;
      stage.textContent = state.step
        ? t("Шаг ","Step ","Schritt ","Paso ")+state.step+" / "+last
        : t("Обзор","Overview","Überblick","Resumen")+" · "+last+" "+
          t(last < 5 ? "шага" : "шагов","steps","Schritte","pasos");
      slider.setAttribute("aria-valuetext",stage.textContent+". "+item.title);
      title.textContent = item.title;
      note.textContent = item.detail;
      live.dataset.stop = String(Boolean(item.stop));
      boundary.textContent = state.action === "registry"
        ? t("H1, H2 и H3 — условные блоки модели. Для проверки локальной записи транзит через R1 и R2 не нужен.",
            "H1, H2 and H3 are example blocks. Checking a local record requires no transit via R1 or R2.",
            "H1, H2 und H3 sind Beispielblöcke. Die Prüfung vor Ort braucht keinen Transit über R1 oder R2.",
            "H1, H2 y H3 son bloques de ejemplo. La verificación local no requiere tránsito por R1 o R2.")
        : state.action === "agent"
          ? t("Выберите «Отзыв перед повтором», чтобы увидеть, как узлы с разными записями принимают решение.",
              "Select “Revoked before retry” to see how nodes decide using different records.",
              "Wählen Sie „Entzug vor Wiederholung“, um Entscheidungen bei unterschiedlichem Stand zu vergleichen.",
              "Elija «Revocar antes del reintento» para comparar decisiones con registros distintos.")
          : t("X и Y — узлы доступа. R1 и R2 передают пакеты между организациями.",
              "X and Y are access nodes. R1 and R2 carry packets between organizations.",
              "X und Y sind Zugangsknoten. R1 und R2 leiten Pakete zwischen den Organisationen weiter.",
              "X e Y son nodos de acceso. R1 y R2 reenvían paquetes entre las organizaciones.");
      play.textContent = playing ? t("Пауза","Pause","Pause","Pausa")
        : state.step === last ? t("Сначала","Restart","Von vorn","Reiniciar")
        : state.step ? t("Продолжить","Resume","Fortsetzen","Continuar")
        : t("Показать","Play","Abspielen","Reproducir");
      next.disabled = state.step === last;
      draw();
    }
    function stop() {
      clearTimeout(timer);
      playing = false;
    }
    function advance() {
      const last = steps.length - 1;
      if (state.step < last) state.step++;
      if (state.step === last) stop();
      render();
      if (playing) timer = setTimeout(advance, 4500);
    }
    function update(values) {
      stop();
      Object.assign(state,{step:0},values);
      render();
    }
    for (const el of scenario) el.addEventListener("click", () => update({action:el.dataset.ix}));
    pathBox.addEventListener("change", () => update({path:pathBox.value}));
    trustBox.addEventListener("change", () => update({trust:trustBox.value}));
    slider.addEventListener("input", () => update({step:Number(slider.value)}));
    next.addEventListener("click", () => { stop(); advance(); });
    play.addEventListener("click", () => {
      if (playing) { stop(); render(); return; }
      if (state.step === steps.length-1) state.step = 0;
      playing = true;
      advance();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && playing) { stop(); render(); }
    });
    render();
    let previous = 0;
    if ("ResizeObserver" in window) {
      new ResizeObserver(entries => {
        const w = Math.round(entries[0].contentRect.width);
        if (w > 0 && w !== previous) { previous = w; draw(); }
      }).observe(map);
    } else {
      window.addEventListener("resize",draw);
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount, {once:true});
  else mount();
})();
