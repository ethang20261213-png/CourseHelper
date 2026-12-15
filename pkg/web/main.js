"use strict";

const byId = id => document.getElementById(id);
const value = id => byId(id).value;
const flag = id => byId(id).checked ? "1" : "0";
const list = byId("courseContainer");
const statusLine = byId("status");
const secrets = ["casPassword", "newjwPassword", "smtpPassword", "JSESSIONID", "route"];

function visibility() {
    byId("casLoginGroup").hidden = byId("dingDingQrLoginEnabled").checked;
    byId("cookiesGroup").hidden = !byId("cookiesEnabled").checked || byId("clearCookies").checked;
    const wait = byId("waitCoursePriority").checked;
    byId("intervalGroup").hidden = !wait;
    byId("allsmtpGroup").hidden = !wait;
    byId("smtpGroup").hidden = !byId("smtpEnabled").checked;
    byId("startTimeGroup").hidden = wait;
}

function sortButtons() {
    for (const row of list.children) {
        row.querySelector(".move-up").disabled = !row.previousElementSibling;
        row.querySelector(".move-down").disabled = !row.nextElementSibling;
    }
}

function addRow(course = "", enabled = "1") {
    const row = byId("rowTemplate").content.firstElementChild.cloneNode(true);
    row.querySelector(".course-input").value = course;
    row.querySelector(".course-checkbox").checked = enabled === "1";
    list.append(row);
}

list.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (!button) return;
    const row = button.closest(".course-row");
    if (button.matches(".delete")) row.remove();
    if (button.matches(".move-up") && row.previousElementSibling) {
        list.insertBefore(row, row.previousElementSibling);
    }
    if (button.matches(".move-down") && row.nextElementSibling) {
        list.insertBefore(row.nextElementSibling, row);
    }
    sortButtons();
});
byId("addCourse").addEventListener("click", () => { addRow(); sortButtons(); });
byId("configForm").addEventListener("submit", event => event.preventDefault());
byId("configForm").addEventListener("change", visibility);
byId("clearCookies").addEventListener("change", () => {
    if (byId("clearCookies").checked) {
        byId("JSESSIONID").value = "";
        byId("route").value = "";
    }
});

function fill(c) {
    const fields = {
        casUsername: c.cas_login.username, newjwUsername: c.newjw_login.username,
        userAgent: c.user_agent, xueNian: c.time.XueNian, xueQi: c.time.XueQi,
        interval: c.wait_course.interval, startTime: c.start_time,
        smtpHost: c.smtp_email.host, smtpUsername: c.smtp_email.username,
        smtpPort: c.smtp_email.port || 465, smtpTo: c.smtp_email.to
    };
    for (const [id, val] of Object.entries(fields)) byId(id).value = val ?? "";
    byId("casPriority").checked = c.cas_login.level < c.newjw_login.level;
    byId("newjwPriority").checked = !byId("casPriority").checked;
    byId("dingDingQrLoginEnabled").checked = c.cas_login.dingDingQrLoginEnabled === "1";
    byId("cookiesEnabled").checked = c.cookies.enabled === "1";
    byId("waitCoursePriority").checked = c.wait_course.enabled === "1";
    byId("smtpEnabled").checked = c.smtp_email.enabled === "1";
    byId("clearCookies").checked = false;
    const s = c.secret_status;
    const set = [s.cas_password_set, s.newjw_password_set, s.smtp_password_set, s.cookies_set, s.cookies_set];
    secrets.forEach((id, i) => {
        byId(id).value = "";
        byId(id).placeholder = set[i] ? "已设置，留空保留" : "未设置";
    });
    list.replaceChildren();
    for (const [course, enabled] of c.course || []) addRow(course, enabled);
    sortButtons();
    visibility();
}

function collect() {
    const course = Array.from(list.children, row => [
        row.querySelector(".course-input").value,
        row.querySelector(".course-checkbox").checked ? "1" : "0"
    ]);
    if (course.length === 0 || course.some(([name]) => !name)) throw new Error("请填写课程编号。");
    const clear = byId("clearCookies").checked;
    return {
        cas_login: {username: value("casUsername"), password: value("casPassword"),
            dingDingQrLoginEnabled: flag("dingDingQrLoginEnabled"), level: flag("newjwPriority")},
        newjw_login: {username: value("newjwUsername"), password: value("newjwPassword"), level: flag("casPriority")},
        cookies: {JSESSIONID: clear ? "" : value("JSESSIONID"), route: clear ? "" : value("route"),
            enabled: flag("cookiesEnabled")},
        clear_cookies: clear, user_agent: value("userAgent"),
        time: {XueNian: value("xueNian"), XueQi: value("xueQi")}, course,
        wait_course: {interval: Number(value("interval")), enabled: flag("waitCoursePriority")},
        smtp_email: {host: value("smtpHost"), port: Number(value("smtpPort")), username: value("smtpUsername"),
            password: value("smtpPassword"), to: value("smtpTo"), enabled: flag("smtpEnabled")},
        start_time: value("startTime")
    };
}

async function load(saved) {
    byId("save").disabled = true;
    try {
        const res = await fetch("/getConfig", {cache: "no-store"});
        if (!res.ok) throw new Error();
        fill(await res.json());
        statusLine.textContent = saved ? "已保存，请返回终端按回车继续。" : "配置已载入。";
        byId("save").disabled = false;
    } catch {
        statusLine.textContent = (saved ? "已保存，但重新载入失败。" : "读取失败。") + "请检查终端、配置及密钥。";
    }
}

byId("save").addEventListener("click", async () => {
    byId("save").disabled = true;
    statusLine.textContent = "正在保存…";
    try {
        const res = await fetch("/saveConfig", {
            method: "POST", headers: {"Content-Type": "application/json", "X-Requested-With": "CourseHelper"},
            body: JSON.stringify(collect())
        });
        if (!res.ok) throw new Error(await res.text());
        for (const id of secrets) byId(id).value = "";
        await load(true);
    } catch (err) {
        statusLine.textContent = err instanceof TypeError ? "连接已关闭，请查看终端。" : err.message;
        byId("save").disabled = false;
    }
});
load(false);
