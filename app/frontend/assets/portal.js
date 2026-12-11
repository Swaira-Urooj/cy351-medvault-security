
const element = (id) => document.getElementById(id);

const state = {
  session: null,
  appointments: [],
  filter: "all",
  loading: false,
  loaded: false,
  listError: "",
  requestNumber: 0,
  detail: null,
};

const dateTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

const tableDate = new Intl.DateTimeFormat(undefined, {
  weekday: "short",
  month: "short",
  day: "numeric",
  year: "numeric",
});

const summaryDate = new Intl.DateTimeFormat(undefined, {
  month: "short",
  year: "numeric",
});

const timeOnly = new Intl.DateTimeFormat(undefined, {
  timeStyle: "short",
});

const isDoctor = () => state.session?.user.role === "doctor";
const isPatient = () => state.session?.user.role === "patient";
const isAdmin = () => state.session?.user.role === "admin";
const isLabStaff = () => state.session?.user.role === "lab_staff";

const counterpart = (appointment) =>
  isDoctor() ? appointment.patient_name : appointment.doctor_name;

const statusName = (status) =>
  status === "CONFIRMED"
    ? "Confirmed"
    : status === "CANCELLED"
      ? "Cancelled"
      : "Requested";


class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}


async function request(
  path,
  { method = "GET", body, session = state.session } = {}
) {
  const headers = { Accept: "application/json" };

  if (session) {
    headers.Authorization = "Bearer " + session.token;
  }

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch("/api/v1" + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: session?.controller.signal,
    cache: "no-store",
  });

  if (
    response.status === 401 &&
    session &&
    session === state.session
  ) {
    clearSession("Your session expired. Sign in again to continue.");
    throw new DOMException("Session expired", "AbortError");
  }

  const payload = await response.json().catch(() => null);

  if (!response.ok) {
    const message =
      typeof payload?.detail === "string"
        ? payload.detail
        : "The request could not be completed.";

    throw new RequestError(response.status, message);
  }

  return payload;
}


function make(tag, text, className) {
  const node = document.createElement(tag);

  if (text !== undefined) {
    node.textContent = text;
  }

  if (className) {
    node.className = className;
  }

  return node;
}


function showMessage(id, text = "", success = false) {
  const target = element(id);

  target.textContent = text;
  target.hidden = !text;
  target.classList.toggle("success", success);
}


function messageFor(error, fallback) {
  return error instanceof RequestError ? error.message : fallback;
}


function clearSession(message = "") {
  state.session?.controller.abort();

  state.session = null;
  state.appointments = [];
  state.detail = null;
  state.loading = false;
  state.loaded = false;
  state.listError = "";
  state.requestNumber++;

  element("booking-dialog").close();
  element("detail-dialog").close();

  element("appointments").replaceChildren();
  element("detail-list").replaceChildren();
  element("booking-doctor").replaceChildren();

  element("workspace").hidden = true;
  element("sign-in").hidden = false;

  element("login-password").value = "";
  element("login-password").type = "password";

  element("password-toggle").textContent = "Show";
  element("password-toggle").setAttribute("aria-pressed", "false");

  element("refresh").disabled = false;

  renderSummary();

  showMessage("dashboard-message");
  showMessage("login-error", message);

  element("login-email").focus();
}


// LOGIN

element("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();

  const button = event.currentTarget.querySelector("[type=submit]");

  button.disabled = true;
  showMessage("login-error");

  try {
    const login = await request("/auth/login", {
      method: "POST",
      body: {
        email: element("login-email").value.trim(),
        password: element("login-password").value,
      },
      session: null,
    });

    const session = {
      token: login.access_token,
      controller: new AbortController(),
    };

    session.user = await request("/auth/me", { session });

    state.session = session;

    element("login-password").value = "";

    if (openWorkspace()) {
      void loadAppointments();
    }

  } catch (error) {
    if (error.name === "AbortError") return;

    showMessage(
      "login-error",
      messageFor(
        error,
        "Unable to reach MedVault. Check that the app is running."
      )
    );

  } finally {
    button.disabled = false;
  }
});


// PASSWORD VISIBILITY

element("password-toggle").addEventListener("click", (event) => {
  const input = element("login-password");

  const show = input.type === "password";

  input.type = show ? "text" : "password";

  event.currentTarget.textContent = show ? "Hide" : "Show";

  event.currentTarget.setAttribute(
    "aria-pressed",
    String(show)
  );
});


// DEMO ACCOUNT SHORTCUTS

document.querySelectorAll("[data-email]").forEach((button) => {
  button.addEventListener("click", () => {
    element("login-email").value = button.dataset.email;
    element("login-password").focus();
  });
});


// OPEN WORKSPACE

function openWorkspace() {
  const userRole = state.session?.user.role;

  if (!["patient", "doctor"].includes(userRole)) {
    clearSession(
      "This account does not have access to the appointment workspace."
    );

    return false;
  }

  const doctor = isDoctor();
  const role = doctor ? "Doctor" : "Patient";

  element("sign-in").hidden = true;
  element("workspace").hidden = false;

  element("workspace-role").textContent = role + " workspace";
  element("profile-email").textContent = state.session.user.email;

  element("new-appointment").hidden = doctor;

  element("dashboard-title").textContent =
    doctor ? "Appointment queue" : "My appointments";

  element("counterpart-column").textContent =
    doctor ? "Patient" : "Doctor";

  element("search-label").textContent =
    doctor ? "Search by patient" : "Search by doctor";

  element("search").placeholder =
    doctor ? "Search by patient" : "Search by doctor";

  element("search").value = "";

  setFilter("all");

  showMessage("dashboard-message");

  element("dashboard-title").focus();

  window.scrollTo(0, 0);

  return true;
}


// FILTERS

function setFilter(filter) {
  state.filter = filter;

  document.querySelectorAll("[data-status]").forEach((button) => {
    button.setAttribute(
      "aria-pressed",
      String(button.dataset.status === filter)
    );
  });

  renderList();
}


// NEXT APPOINTMENT

function nextAppointment() {
  const now = Date.now();

  return state.appointments.find(
    (appointment) =>
      Date.parse(appointment.scheduled_at) > now
  );
}


// DASHBOARD SUMMARY

function renderSummary() {
  const visibleData = state.loaded;

  const requested = state.appointments.filter(
    (appointment) => appointment.status === "REQUESTED"
  );

  const next = nextAppointment();

  element("stat-total").textContent =
    visibleData ? state.appointments.length : "—";

  element("stat-requested").textContent =
    visibleData ? requested.length : "—";

  element("stat-confirmed").textContent =
    visibleData
      ? state.appointments.filter(
          (appointment) => appointment.status === "CONFIRMED"
        ).length
      : "—";

  element("next-date").hidden = !next;
  element("next-open").hidden = !next;

  if (next) {
    const day = new Date(next.scheduled_at);

    element("next-day").textContent = day.getDate();

    element("next-day-label").textContent =
      summaryDate.format(day);

    element("next-person").textContent =
      counterpart(next);

    element("next-time").textContent =
      timeOnly.format(day) + " · " + statusName(next.status);

  } else {
    element("next-person").textContent = "";

    element("next-time").textContent =
      visibleData ? "No upcoming appointments." : "";
  }
}


// APPOINTMENT TABLE ROW

function appointmentRow(appointment) {
  const row = make("tr");

  row.setAttribute("role", "row");

  const name = counterpart(appointment);

  const scheduledTime = new Date(appointment.scheduled_at);

  const date = make("time");

  date.dateTime = appointment.scheduled_at;

  date.append(
    make("strong", tableDate.format(scheduledTime)),
    make("span", timeOnly.format(scheduledTime))
  );

  row.insertCell().append(date);

  const nameCell = row.insertCell();

  nameCell.append(
    make("strong", name, "counterpart")
  );

  if (appointment.notes) {
    nameCell.append(
      document.createElement("br"),
      make("small", appointment.notes, "notes")
    );
  }

  const statusClass =
    appointment.status === "CONFIRMED"
      ? "status-text confirmed"
      : "status-text";

  row.insertCell().append(
    make("span", statusName(appointment.status), statusClass)
  );

  const review =
    isDoctor() && appointment.status === "REQUESTED";

  const action = make(
    "button",
    review ? "Review" : "View",
    "row-action"
  );

  action.type = "button";

  action.setAttribute(
    "aria-label",
    (review ? "Review" : "View") +
      " appointment with " +
      name
  );

  action.addEventListener("click", () => {
    void openDetails(appointment);
  });

  row.insertCell().append(action);

  for (const cell of row.cells) {
    cell.setAttribute("role", "cell");
  }

  return row;
}


// RENDER APPOINTMENT LIST

function renderList() {
  const query = element("search").value
    .trim()
    .toLocaleLowerCase();

  const rows = state.appointments.filter((appointment) =>
    (state.filter === "all" ||
      appointment.status === state.filter) &&
    counterpart(appointment).toLocaleLowerCase().includes(query)
  );

  element("appointments").replaceChildren(
    ...rows.map(appointmentRow)
  );

  element("table-wrap").hidden = rows.length === 0;
  element("empty-state").hidden = rows.length > 0;

  let title = "No appointments yet";

  let description = isDoctor()
    ? "New requests assigned to you will appear here."
    : "Your appointment requests will appear here.";

  if (state.loading && !state.loaded) {
    title = "Loading appointments…";
    description = "";

  } else if (state.listError && !state.loaded) {
    title = "Appointments unavailable";
    description = "Try refreshing the schedule.";

  } else if (state.filter !== "all" || query) {
    title = "No matching appointments";
    description = "Try another name or status filter.";
  }

  element("empty-title").textContent = title;
  element("empty-description").textContent = description;
}


// LOAD APPOINTMENTS

async function loadAppointments() {
  const session = state.session;

  if (!session) return;

  const requestNumber = ++state.requestNumber;

  state.loading = true;
  state.listError = "";

  element("refresh").disabled = true;

  renderSummary();
  renderList();

  try {
    const appointments = await request(
      "/appointments",
      { session }
    );

    if (
      state.session === session &&
      requestNumber === state.requestNumber
    ) {
      state.appointments = appointments;
      state.loaded = true;
    }

  } catch (error) {
    if (
      state.session === session &&
      requestNumber === state.requestNumber
    ) {
      state.listError = messageFor(
        error,
        "Could not load the schedule. Try refreshing."
      );

      showMessage(
        "dashboard-message",
        state.listError
      );
    }

  } finally {
    if (
      state.session === session &&
      requestNumber === state.requestNumber
    ) {
      state.loading = false;

      element("refresh").disabled = false;

      renderSummary();
      renderList();
    }
  }
}


// BOOKING FORM

const bookingDialog = element("booking-dialog");
const bookingForm = element("booking-form");

const bookingSubmit = bookingForm.querySelector(
  "[type=submit]"
);


function dateInputValue(date) {
  const month = String(date.getMonth() + 1).padStart(2, "0");

  const day = String(date.getDate()).padStart(2, "0");

  return [
    date.getFullYear(),
    month,
    day,
  ].join("-");
}


// OPEN BOOKING

async function openBooking() {
  const session = state.session;

  if (
    !session ||
    !isPatient() ||
    bookingDialog.open
  ) {
    return;
  }

  const doctor = element("booking-doctor");

  bookingForm.reset();

  showMessage("booking-error");

  doctor.replaceChildren(
    new Option("Loading doctors…", "")
  );

  doctor.disabled = true;
  bookingSubmit.disabled = true;

  element("booking-date").min =
    dateInputValue(new Date());

  element("timezone-note").textContent =
    "Times are shown in " +
    Intl.DateTimeFormat().resolvedOptions().timeZone +
    ".";

  bookingDialog.showModal();

  try {
    const doctors = await request(
      "/doctors",
      { session }
    );

    if (
      state.session !== session ||
      !bookingDialog.open
    ) {
      return;
    }

    doctor.replaceChildren(
      new Option(
        doctors.length
          ? "Select a doctor"
          : "No doctors available",
        ""
      )
    );

    for (const entry of doctors) {
      doctor.add(
        new Option(entry.name, entry.id)
      );
    }

    doctor.disabled = doctors.length === 0;

    bookingSubmit.disabled = doctors.length === 0;

    if (!doctor.disabled) {
      doctor.focus();
    }

  } catch (error) {
    if (
      state.session === session &&
      bookingDialog.open
    ) {
      doctor.replaceChildren(
        new Option("Doctors unavailable", "")
      );

      showMessage(
        "booking-error",
        messageFor(
          error,
          "Could not load doctors. Reopen the form to retry."
        )
      );
    }
  }
}


// SUBMIT BOOKING

bookingForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const session = state.session;

  if (!session || !isPatient()) return;

  const date = new Date(
    element("booking-date").value +
    "T" +
    element("booking-time").value
  );

  if (
    !Number.isFinite(date.getTime()) ||
    date <= new Date()
  ) {
    showMessage(
      "booking-error",
      "Choose a future date and time."
    );

    return;
  }

  bookingSubmit.disabled = true;

  showMessage("booking-error");

  try {
    await request("/appointments", {
      method: "POST",

      body: {
        doctor_id: element("booking-doctor").value,
        scheduled_at: date.toISOString(),
        notes: element("booking-notes").value,
      },

      session,
    });

    if (state.session !== session) return;

    bookingDialog.close();

    element("search").value = "";

    setFilter("all");

    showMessage(
      "dashboard-message",
      "Appointment requested.",
      true
    );

    await loadAppointments();

  } catch (error) {
    if (state.session === session) {
      showMessage(
        "booking-error",
        messageFor(
          error,
          "Could not request the appointment."
        )
      );
    }

  } finally {
    if (
      state.session === session &&
      bookingDialog.open
    ) {
      bookingSubmit.disabled = false;
    }
  }
});


// APPOINTMENT DETAILS

const detailDialog = element("detail-dialog");

const confirmButton = element("confirm-appointment");


function renderDetails(appointment) {
  const pairs = [
    ["Doctor", appointment.doctor_name],
    ["Patient", appointment.patient_name],
    [
      "Date and time",
      dateTime.format(
        new Date(appointment.scheduled_at)
      ),
    ],
    ["Status", statusName(appointment.status)],
  ];

  const detailList = element("detail-list");

  detailList.replaceChildren();

  for (const [label, value] of pairs) {
    const item = document.createElement("div");

    item.append(
      make("dt", label),
      make("dd", value)
    );

    detailList.append(item);
  }

  if (appointment.notes) {
    const item = document.createElement("div");

    item.append(
      make("dt", "Notes"),
      make("dd", appointment.notes)
    );

    detailList.append(item);
  }

  element("detail-description").textContent =
    counterpart(appointment);

  confirmButton.hidden =
    !isDoctor() ||
    appointment.status !== "REQUESTED";
}


// OPEN APPOINTMENT DETAILS

async function openDetails(appointment) {
  const session = state.session;

  if (!session) return;

  state.detail = appointment;

  confirmButton.disabled = true;

  showMessage("detail-error");

  renderDetails(appointment);

  detailDialog.showModal();

  try {
    const fresh = await request(
      "/appointments/" + appointment.id,
      { session }
    );

    if (
      state.session === session &&
      detailDialog.open &&
      state.detail?.id === appointment.id
    ) {
      state.detail = {
        ...appointment,
        ...fresh,
      };

      renderDetails(state.detail);

      confirmButton.disabled = false;
    }

  } catch (error) {
    if (
      state.session === session &&
      detailDialog.open &&
      state.detail?.id === appointment.id
    ) {
      showMessage(
        "detail-error",
        messageFor(
          error,
          "Could not load the latest appointment details."
        )
      );
    }
  }
}


// CONFIRM APPOINTMENT

confirmButton.addEventListener("click", async () => {
  const session = state.session;

  const appointment = state.detail;

  if (
    !session ||
    !appointment ||
    !isDoctor()
  ) {
    return;
  }

  confirmButton.disabled = true;

  showMessage("detail-error");

  try {
    const confirmed = await request(
      "/appointments/" +
        appointment.id +
        "/confirm",
      {
        method: "POST",
        session,
      }
    );

    if (state.session !== session) return;

    if (
      detailDialog.open &&
      state.detail?.id === appointment.id
    ) {
      state.detail = {
        ...appointment,
        ...confirmed,
      };

      renderDetails(state.detail);
    }

    showMessage(
      "dashboard-message",
      "Appointment confirmed.",
      true
    );

    await loadAppointments();

  } catch (error) {
    if (state.session !== session) return;

    if (
      detailDialog.open &&
      state.detail?.id === appointment.id
    ) {
      showMessage(
        "detail-error",
        messageFor(
          error,
          "Could not confirm the appointment."
        )
      );

      if (error.status === 409) {
        state.detail = {
          ...appointment,
          status: "CONFIRMED",
        };

        renderDetails(state.detail);

      } else {
        confirmButton.disabled = false;
      }
    }

    if (error.status === 409) {
      await loadAppointments();
    }
  }
});


// CLOSE DIALOGS

document.querySelectorAll("[data-close]").forEach((button) => {
  button.addEventListener("click", () => {
    button.closest("dialog").close();
  });
});


// NEXT APPOINTMENT SHORTCUT

element("next-open").addEventListener("click", () => {
  const next = nextAppointment();

  if (next) {
    void openDetails(next);
  }
});


// SIGN OUT

element("sign-out").addEventListener("click", () => {
  if (state.session) {
    const logoutSession = {
      ...state.session,
      controller: new AbortController(),
    };

    void request("/auth/logout", {
      method: "POST",
      session: logoutSession,
    }).catch(() => {
      // Local sign-out also works when the API is unavailable.
    });
  }

  clearSession();
});


// BUTTON EVENTS

element("new-appointment").addEventListener("click", () => {
  void openBooking();
});


element("refresh").addEventListener("click", () => {
  showMessage("dashboard-message");

  void loadAppointments();
});


element("search").addEventListener("input", renderList);


document.querySelectorAll("[data-status]").forEach((button) => {
  button.addEventListener("click", () => {
    setFilter(button.dataset.status);
  });
});
