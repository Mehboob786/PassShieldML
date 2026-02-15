import streamlit as st

from passshieldml.engine import PasswordStrengthEngine


st.set_page_config(page_title="PassShieldML", page_icon="🛡️", layout="centered")

st.title("PassShieldML")
st.caption("Password strength checker with regex + ML + leak intelligence")

engine = PasswordStrengthEngine()

with st.expander("Advanced Options"):
    personal_terms_raw = st.text_input(
        "Personal terms to avoid (comma-separated)",
        placeholder="name,email,username,birthyear",
    )
    generated_length = st.slider("Generated password length", min_value=12, max_value=40, value=16)
    if st.button("Generate Strong Password"):
        st.code(engine.generate_strong_password(generated_length), language="text")

password = st.text_input("Enter password", type="password", placeholder="Type a password to test")
online_breach_check = st.checkbox(
    "Check if this password appears in online leaked-password databases (k-anonymity via HIBP)",
    value=False,
    help="Only the first 5 chars of SHA-1 hash are sent, not your raw password.",
)

if password:
    personal_terms = [item.strip() for item in personal_terms_raw.split(",") if item.strip()]
    report = engine.evaluate(
        password=password,
        personal_terms=personal_terms,
        enable_online_breach_check=online_breach_check,
    )

    st.subheader("Result")
    st.metric("Strength Score", f"{report.score}/100", report.label)
    st.progress(report.score / 100)
    st.write(f"Model confidence that password is strong: **{report.ml_probability:.1%}**")

    if report.label == "Weak":
        st.error("This password is weak and should be improved.")
    elif report.label == "Moderate":
        st.warning("This password is acceptable but can be strengthened.")
    else:
        st.success("This password is strong.")

    st.subheader("Leak Intelligence")
    if report.breach_detected:
        st.error(f"This password appears in leaked datasets (observed count: {report.breach_count:,}).")
    else:
        st.success("No leak match found in enabled checks.")

    st.write(f"Lookup source: **{report.breach_source}**")
    if report.breach_events:
        st.write("Known related events:")
        for event in report.breach_events:
            st.write(f"- {event}")
    if report.breach_lookup_error:
        st.warning(f"Online leak lookup failed: {report.breach_lookup_error}")

    st.subheader("Advanced Security Metrics")
    st.write(f"Estimated entropy: **{report.entropy_bits} bits**")
    st.write("Estimated crack times:")
    st.write(f"- Offline fast hash attack: **{report.crack_times['offline_fast_hash']}**")
    st.write(f"- Offline slow hash attack: **{report.crack_times['offline_slow_hash']}**")
    st.write(f"- Online rate-limited attack: **{report.crack_times['online_rate_limited']}**")

    st.subheader("Suggestions")
    for item in report.suggestions:
        st.write(f"- {item}")

    st.subheader("Feature Breakdown")
    st.json(
        {
            "length": int(report.features["length"]),
            "has_lower": bool(report.features["has_lower"]),
            "has_upper": bool(report.features["has_upper"]),
            "has_digit": bool(report.features["has_digit"]),
            "has_special": bool(report.features["has_special"]),
            "unique_ratio": round(report.features["unique_ratio"], 2),
            "looks_sequential": bool(report.features["looks_sequential"]),
            "looks_repeated": bool(report.features["looks_repeated"]),
            "has_year": bool(report.features["has_year"]),
            "contains_personal_info": report.contains_personal_info,
            "is_common_password": report.is_common_password,
        }
    )
else:
    st.info("Enter a password to analyze its strength and get security suggestions.")

st.divider()
st.caption("Tip: Never paste your real production passwords into demo tools.")
