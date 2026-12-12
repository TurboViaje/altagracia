
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { defineSecret } = require("firebase-functions/params");
const admin = require("firebase-admin");
const bcrypt = require("bcryptjs");

admin.initializeApp();

const db = admin.firestore();
const auth = admin.auth();
const bootstrapSecret = defineSecret("ADMIN_BOOTSTRAP_SECRET");

function validarTelefono(phone) {
  return typeof phone === "string" && /^04\d{9}$/.test(phone);
}

function validarPassword(password) {
  return typeof password === "string" &&
    password.length >= 10 &&
    password.length <= 72;
}

function uidTelefono(phone) {
  return "pasajero_" + phone;
}

function telefonoAuth(phone) {
  return "+58" + phone.slice(1);
}

function limpiarTexto(value, max = 80) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function crearToken(uid, role) {
  await auth.setCustomUserClaims(uid, { role });
  return auth.createCustomToken(uid, { role });
}

// REGISTRO DE PASAJEROS
exports.registerPassenger = onCall(async (request) => {
  const { phone, password, nombre, apellido } = request.data || {};

  if (!validarTelefono(phone)) {
    throw new HttpsError(
      "invalid-argument",
      "El teléfono debe tener 11 dígitos y comenzar por 04."
    );
  }

  if (!validarPassword(password)) {
    throw new HttpsError(
      "invalid-argument",
      "La contraseña debe tener entre 10 y 72 caracteres."
    );
  }

  const firstName = limpiarTexto(nombre, 50);
  const lastName = limpiarTexto(apellido, 50);

  if (firstName.length < 2 || lastName.length < 2) {
    throw new HttpsError(
      "invalid-argument",
      "Escribe tu nombre y apellido."
    );
  }

  const uid = uidTelefono(phone);
  const userRef = db.collection("usuarios").doc(uid);

  const existing = await auth.getUser(uid).catch(() => null);

  if (existing) {
    throw new HttpsError(
      "already-exists",
      "Este teléfono ya tiene una cuenta."
    );
  }

  const passwordHash = await bcrypt.hash(password, 12);

  let user;

  try {
    user = await auth.createUser({
      uid,
      phoneNumber: telefonoAuth(phone),
      displayName: `${firstName} ${lastName}`
    });

    await userRef.set({
      uid,
      nombre: firstName,
      apellido: lastName,
      telefono: phone,
      role: "passenger",
      creado_en: admin.firestore.FieldValue.serverTimestamp()
    });

    const token = await crearToken(uid, "passenger");

    await db.collection("credenciales").doc(uid).set({
      passwordHash,
      role: "passenger",
      telefono: phone
    });

    return { token, uid };

  } catch (error) {
    if (user) {
      await auth.deleteUser(uid).catch(() => {});
    }

    await userRef.delete().catch(() => {});
    await db.collection("credenciales").doc(uid).delete().catch(() => {});

    console.error("Error registrando pasajero:", error);

    throw new HttpsError(
      "internal",
      "No se pudo completar el registro. Inténtalo nuevamente."
    );
  }
});

// INICIO DE SESIÓN
exports.loginWithPhonePassword = onCall(async (request) => {
  const { phone, password } = request.data || {};

  if (!validarTelefono(phone) || typeof password !== "string") {
    throw new HttpsError(
      "invalid-argument",
      "Teléfono o contraseña inválidos."
    );
  }

  // Buscar pasajero, conductor o administrador
  const posiblesUid = [
    uidTelefono(phone),
    "conductor_" + phone,
    "admin_principal"
  ];

  let uid = null;
  let credential = null;

  for (const posibleUid of posiblesUid) {
    const resultado = await db
      .collection("credenciales")
      .doc(posibleUid)
      .get();

    if (resultado.exists) {
      const datos = resultado.data();

      if (
        posibleUid === "admin_principal" &&
        datos.telefono !== phone
      ) {
        continue;
      }

      uid = posibleUid;
      credential = resultado;
      break;
    }
  }

  if (!credential) {
    throw new HttpsError(
      "unauthenticated",
      "Teléfono o contraseña incorrectos."
    );
  }

  const data = credential.data();
  const valid = await bcrypt.compare(password, data.passwordHash);

  if (!valid) {
    throw new HttpsError(
      "unauthenticated",
      "Teléfono o contraseña incorrectos."
    );
  }

  const user = await auth.getUser(uid).catch(() => null);

  if (!user) {
    throw new HttpsError(
      "unauthenticated",
      "La cuenta no está disponible."
    );
  }

  const token = await crearToken(uid, data.role);

  return {
    token,
    uid,
    role: data.role
  };
});

// CONFIGURACIÓN INICIAL DEL ADMINISTRADOR
exports.bootstrapAdmin = onCall(
  { secrets: [bootstrapSecret] },
  async (request) => {
    const { secret, nombre, phone, password } = request.data || {};

    if (!secret || secret !== bootstrapSecret.value()) {
      throw new HttpsError(
        "permission-denied",
        "Clave inicial incorrecta."
      );
    }

    if (!validarTelefono(phone) || !validarPassword(password)) {
      throw new HttpsError(
        "invalid-argument",
        "Revisa el teléfono y la contraseña."
      );
    }

    const adminRef = db.collection("configuracion").doc("administrador");
    const adminDoc = await adminRef.get();

    if (adminDoc.exists) {
      throw new HttpsError(
        "already-exists",
        "El administrador principal ya fue configurado."
      );
    }

    const uid = "admin_principal";
    const passwordHash = await bcrypt.hash(password, 12);

    try {
      await auth.createUser({
        uid,
        phoneNumber: telefonoAuth(phone),
        displayName: limpiarTexto(nombre, 80) || "Administrador"
      });

      await db.collection("credenciales").doc(uid).set({
        passwordHash,
        role: "admin",
        telefono: phone
      });

      await adminRef.create({
        uid,
        nombre: limpiarTexto(nombre, 80) || "Administrador",
        telefono: phone,
        creado_en: admin.firestore.FieldValue.serverTimestamp()
      });

      const token = await crearToken(uid, "admin");

      return { token, uid };

    } catch (error) {
      await auth.deleteUser(uid).catch(() => {});
      await db.collection("credenciales").doc(uid).delete().catch(() => {});

      console.error("Error creando administrador:", error);

      throw new HttpsError(
        "internal",
        "No se pudo crear el administrador."
      );
    }
  }
);

// REGISTRO DE CONDUCTORES: SOLO ADMINISTRADOR
exports.adminCreateDriver = onCall(async (request) => {
  if (!request.auth || request.auth.token.role !== "admin") {
    throw new HttpsError(
      "permission-denied",
      "Solo el administrador principal puede registrar conductores."
    );
  }

  const data = request.data || {};
  const phone = data.telefono;
  const password = data.password;

  if (!validarTelefono(phone) || !validarPassword(password)) {
    throw new HttpsError(
      "invalid-argument",
      "Teléfono o contraseña inválidos."
    );
  }

  const nombre = limpiarTexto(data.nombre, 100);
  const cedula = limpiarTexto(data.cedula, 30);
  const lineaId = limpiarTexto(data.linea_id, 100);
  const tipo = data.tipo_vehiculo;

  if (
    !nombre ||
    !cedula ||
    !lineaId ||
    !["moto", "carro"].includes(tipo)
  ) {
    throw new HttpsError(
      "invalid-argument",
      "Faltan datos del conductor o del vehículo."
    );
  }

  const lineaDoc = await db.collection("lineas").doc(lineaId).get();

  if (!lineaDoc.exists) {
    throw new HttpsError(
      "not-found",
      "La línea seleccionada no existe."
    );
  }

  const uid = "conductor_" + phone;
  const passwordHash = await bcrypt.hash(password, 12);
  const lineaNombre =
    limpiarTexto(data.linea_nombre, 100) ||
    lineaDoc.data().nombre ||
    "";

  try {
    await auth.createUser({
      uid,
      phoneNumber: telefonoAuth(phone),
      displayName: nombre
    });

    await db.collection("credenciales").doc(uid).set({
      passwordHash,
      role: "driver",
      telefono: phone
    });

    await db.collection("conductores").doc(uid).set({
      uid,
      nombre,
      cedula,
      telefono: phone,
      linea_id: lineaId,
      linea_nombre: lineaNombre,
      vehiculo: {
        tipo,
        modelo: limpiarTexto(data.modelo, 60),
        color: limpiarTexto(data.color, 40),
        placa: limpiarTexto(data.placa, 20)
      },
      en_linea: false,
      carreras_asignadas: 0,
      creado_en: admin.firestore.FieldValue.serverTimestamp()
    });

    await auth.setCustomUserClaims(uid, { role: "driver" });

    return {
      uid,
      mensaje: "Conductor registrado correctamente."
    };

  } catch (error) {
    await auth.deleteUser(uid).catch(() => {});
    await db.collection("credenciales").doc(uid).delete().catch(() => {});
    await db.collection("conductores").doc(uid).delete().catch(() => {});

    console.error("Error creando conductor:", error);

    throw new HttpsError(
      "internal",
      "No se pudo registrar el conductor."
    );
  }
});


