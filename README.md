# RutaSegura Orituco

Aplicación web con Firebase Authentication, Cloud Functions, Firestore y Firebase Hosting.

## Publicar el código en GitHub

1. Crea un repositorio en GitHub.
2. Sube el contenido de esta carpeta a la raíz del repositorio.
3. No subas contraseñas, tokens, claves privadas ni archivos `.env`.

GitHub almacena el código. La aplicación y sus servicios de backend se publican en Firebase; GitHub Pages por sí solo no ejecuta Cloud Functions.

## Desplegar en Firebase

Requisitos: Node.js 20, Firebase CLI y permisos en el proyecto Firebase `rutasegura-58d89`.

```bash
npm install -g firebase-tools
firebase login
firebase use rutasegura-58d89
cd functions
npm install
cd ..
firebase deploy --only functions,firestore:rules,hosting
```

Si `firebase use` indica que el proyecto no está asociado, ejecuta `firebase use --add` y selecciona `rutasegura-58d89`.

## Inicialización del administrador

Antes de llamar a `bootstrapAdmin`, configura el secreto `ADMIN_BOOTSTRAP_SECRET` en Firebase Secret Manager siguiendo el procedimiento de la guía de evolución. No incluyas ese secreto en GitHub ni en el HTML.

## Sin reCAPTCHA

Este paquete no exige Firebase App Check ni integra reCAPTCHA. Se incluye un límite básico de intentos, pero esto no sustituye controles avanzados contra abuso. Supervisa registros, costos y accesos.

## Estado del proyecto

El rediseño simplifica la interfaz y el acceso. No todas las operaciones de carreras, turnos, disponibilidad, bloqueos y pagos están todavía migradas a operaciones autoritativas del servidor. Antes de operar con usuarios reales, completa esa migración y prueba las reglas de Firestore. No relajes las reglas para ocultar errores de permisos.
