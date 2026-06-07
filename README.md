# LAB-14-Bypass-Root-Detection-sur-Android-Techniques-Dynamiques-avec-Frida-Objection-et-Hooks-Natif
# LAB 14 — Bypass Root Detection sur Android
## Techniques Dynamiques : Frida, Objection & Hooks Natifs

---

> ⚠️ **Avertissement légal — À lire absolument**
>
> Utilisez ces techniques **uniquement** sur des appareils/applications que vous possédez ou pour lesquels vous disposez d'une **autorisation écrite** (audit de sécurité, recherche académique, cours encadré).
>
> Rooter ou patcher un appareil peut :
> - Annuler la garantie constructeur
> - Effacer des données personnelles
> - Dégrader certains services (ex. Widevine L1 → L3, Google Pay, etc.)
> - Exposer l'appareil à des vulnérabilités supplémentaires
>
> **Toute utilisation non autorisée engage votre seule responsabilité.**

---

## Table des matières

1. [Objectifs pédagogiques](#1-objectifs-pédagogiques)
2. [Prérequis](#2-prérequis)
3. [Concepts clés](#3-concepts-clés)
4. [Environnement de test](#4-environnement-de-test)
5. [Technique 1 — Objection (no-code)](#5-technique-1--objection-no-code)
6. [Technique 2 — Script Frida personnalisé](#6-technique-2--script-frida-personnalisé)
7. [Technique 3 — Hook Natif (JNI / libc)](#7-technique-3--hook-natif-jni--libc)
8. [Exercices guidés](#8-exercices-guidés)
9. [Dépannage courant](#9-dépannage-courant)
10. [Références](#10-références)

---

## 1. Objectifs pédagogiques

À l'issue de ce lab, vous saurez :

- Identifier les mécanismes de détection de root les plus courants (fichiers, propriétés système, binaires, SafetyNet/Play Integrity)
- Bypasser ces détections dynamiquement **sans recompiler l'APK**
- Utiliser **Frida**, **Objection** et des hooks natifs pour intercepter et modifier le comportement à l'exécution
- Comprendre les limites de chaque approche

---

## 2. Prérequis

### Outils à installer sur la machine hôte

| Outil | Version minimale | Installation |
|---|---|---|
| Python | 3.8+ | [python.org](https://python.org) |
| Frida (client) | 16.x | `pip install frida-tools` |
| Objection | 1.11+ | `pip install objection` |
| ADB | tout récent | Via Android SDK Platform Tools |
| apktool *(optionnel)* | 2.9+ | [apktool.org](https://apktool.org) |

### Appareil Android cible

- Root actif (Magisk, KernelSU, etc.)
- Mode développeur + Débogage USB activés
- `frida-server` correspondant à l'architecture (arm64, x86_64…) déposé dans `/data/local/tmp/`

---

## 3. Concepts clés

### 3.1 Mécanismes de détection de root typiques

```
Vérification de fichiers          → /system/app/Superuser.apk, /sbin/su, etc.
Vérification de propriétés sys    → ro.debuggable, ro.secure
Exécution de commandes            → Runtime.exec("which su")
Vérification de packages          → com.topjohnwu.magisk, com.noshufou.android.su
SafetyNet / Play Integrity API    → Attestation cryptographique Google
Détection de hooks (anti-Frida)   → /proc/self/maps, port 27042, noms de threads
```

### 3.2 Approche dynamique vs statique

| | Statique (repackaging) | Dynamique (Frida) |
|---|---|---|
| Modifie l'APK | ✅ Oui | ❌ Non |
| Nécessite root | ❌ Non | ✅ Oui |
| Rapide à itérer | ❌ Non | ✅ Oui |
| Résiste au cert pinning | ❌ Partiel | ✅ Oui |
| Contourne l'anti-tamper | ❌ Difficile | ✅ Oui |

---

## 4. Environnement de test

### Démarrer frida-server sur l'appareil

```bash
adb push frida-server-<version>-android-arm64 /data/local/tmp/frida-server
adb shell chmod +x /data/local/tmp/frida-server
adb shell "/data/local/tmp/frida-server &"
```

### Vérifier la connexion

```bash
frida-ps -U          # liste les processus via USB
adb forward tcp:27042 tcp:27042   # si connexion TCP préférée
```

---

## 5. Technique 1 — Objection (no-code)

Objection est une surcouche Frida qui automatise les bypasses courants.

### Lancer Objection sur l'app cible

```bash
objection -g <package.name> explore
```

### Commandes utiles dans le REPL Objection

```bash
# Bypass générique de root detection
android root disable

# Bypass SSL pinning
android sslpinning disable

# Lister les classes chargées
android hooking list classes

# Lister les méthodes d'une classe
android hooking list class_methods com.example.app.security.RootChecker

# Hooker une méthode pour logger ses appels
android hooking watch class_method com.example.app.security.RootChecker.isRooted --dump-args --dump-return
```

> **Limitation :** `android root disable` ne couvre pas tous les vecteurs. Les apps avancées nécessitent un script Frida sur mesure.

---

## 6. Technique 2 — Script Frida personnalisé

### 6.1 Structure de base d'un script Frida (JavaScript)

```javascript
Java.perform(function () {

    // Hook d'une méthode Java
    var RootChecker = Java.use("com.example.app.security.RootChecker");

    RootChecker.isRooted.implementation = function () {
        console.log("[*] isRooted() appelé — retour forcé à false");
        return false;
    };

    // Hook de Runtime.exec pour bloquer "su"
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
        if (cmd.indexOf("su") !== -1) {
            console.log("[*] Runtime.exec('" + cmd + "') intercepté");
            return this.exec("ls"); // commande inoffensive
        }
        return this.exec(cmd);
    };

});
```

### 6.2 Exécuter le script

```bash
# Injection dans un processus déjà lancé
frida -U -n <NomDuProcessus> -l bypass_root.js

# Spawn (démarrer l'app puis injecter)
frida -U -f <package.name> -l bypass_root.js --no-pause
```

### 6.3 Bypass des fichiers su (vérification filesystem)

```javascript
Java.perform(function () {
    var File = Java.use("java.io.File");

    File.exists.implementation = function () {
        var path = this.getAbsolutePath();
        var rootPaths = ["/system/bin/su", "/system/xbin/su", "/sbin/su",
                         "/system/app/Superuser.apk", "/data/local/tmp/su"];
        for (var i = 0; i < rootPaths.length; i++) {
            if (path === rootPaths[i]) {
                console.log("[*] File.exists() bloqué pour : " + path);
                return false;
            }
        }
        return this.exists();
    };
});
```

### 6.4 Bypass des propriétés système

```javascript
Java.perform(function () {
    var SystemProperties = Java.use("android.os.SystemProperties");

    SystemProperties.get.overload("java.lang.String").implementation = function (key) {
        if (key === "ro.debuggable" || key === "ro.secure") {
            console.log("[*] SystemProperties.get(" + key + ") intercepté");
            return key === "ro.secure" ? "1" : "0";
        }
        return this.get(key);
    };
});
```

---

## 7. Technique 3 — Hook Natif (JNI / libc)

Pour les apps avec vérifications en code natif (.so), il faut hooker au niveau de la libc.

### 7.1 Intercepter `access()` et `fopen()`

```javascript
// Hook natif avec Frida Interceptor
Interceptor.attach(Module.findExportByName("libc.so", "access"), {
    onEnter: function (args) {
        this.path = args[0].readUtf8String();
    },
    onLeave: function (retval) {
        var rootPaths = ["/system/bin/su", "/sbin/su", "/system/xbin/su"];
        if (rootPaths.some(p => this.path && this.path.includes(p))) {
            console.log("[*] access() bloqué pour : " + this.path);
            retval.replace(-1); // simule "fichier non trouvé"
        }
    }
});

Interceptor.attach(Module.findExportByName("libc.so", "fopen"), {
    onEnter: function (args) {
        this.path = args[0].readUtf8String();
    },
    onLeave: function (retval) {
        if (this.path && this.path.includes("su")) {
            console.log("[*] fopen() bloqué pour : " + this.path);
            retval.replace(ptr(0)); // retourne NULL
        }
    }
});
```

### 7.2 Trouver la fonction native à hooker

```bash
# Lister les exports d'une bibliothèque native
frida-ps -U  # récupérer le PID
# Puis dans un script :
# Module.enumerateExports("libapp.so").forEach(e => console.log(e.name))
```

---

## 8. Exercices guidés

Pour recevoir des **commandes prêtes à copier-coller** adaptées à votre environnement, répondez aux questions suivantes :

### Informations à fournir

```
1. OS de la machine hôte   : Windows / macOS / Linux  +  version Python
2. Modèle de l'appareil    : ex. Pixel 6, Samsung A54, émulateur AVD...
3. Version Android         : ex. Android 13 (API 33)
4. Package de l'app cible  : ex. com.example.bankapp
5. Erreur rencontrée       : coller la sortie exacte du terminal
```

### Ce que vous obtiendrez

- Commandes adaptées à votre shell (PowerShell, bash, zsh)
- Gestion des drivers ADB (notamment Windows)
- Script Frida ciblant le mécanisme de détection exact de votre app
- Commandes de diagnostic si Frida ne s'attache pas

---

## 9. Dépannage courant

| Symptôme | Cause probable | Solution |
|---|---|---|
| `Failed to attach: process not found` | App pas lancée ou mauvais package | `frida-ps -U` pour vérifier le nom exact |
| `Unable to connect to remote frida-server` | frida-server pas démarré | `adb shell "/data/local/tmp/frida-server &"` |
| `Script threw an exception: Java.perform` | Frida injecté avant le chargement de la JVM | Utiliser `--no-pause` avec spawn mode |
| Version mismatch Frida client/server | Versions différentes | `pip install frida==<version_server>` |
| App plante au démarrage | Anti-Frida actif | Utiliser Magisk Hide / Shamiko + Frida gadget |
| `INSTALL_FAILED_TEST_ONLY` | APK debug seulement | `adb install -t app.apk` |

---

## 10. Références

- [Frida Documentation](https://frida.re/docs/)
- [Objection GitHub](https://github.com/sensepost/objection)
- [OWASP MASTG — Android Root Detection](https://mas.owasp.org/MASTG/)
- [Magisk Documentation](https://topjohnwu.github.io/Magisk/)
- [Frida Codeshare — Root bypass scripts](https://codeshare.frida.re/@pcipolloni/universal-android-ssl-pinning-bypass-with-frida/)

---

*Lab réalisé dans un cadre académique — usage éthique et légal uniquement.*
