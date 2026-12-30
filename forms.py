import re

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField
from wtforms.validators import (
    DataRequired,
    InputRequired,
    Length,
    EqualTo,
    Regexp,
    ValidationError
)


def strip_text(value):
    return (value or "").strip()


# Login Form
class LoginForm(FlaskForm):

    username = StringField(
        "Username",
        filters=[strip_text],
        validators=[DataRequired(), Length(max=32)]
    )

    password = PasswordField(
        "Password",
        validators=[InputRequired()]
    )


# Registration Form
class RegistrationForm(FlaskForm):

    username = StringField(
        "Username",
        filters=[strip_text],
        validators=[
            Regexp(
                r"\A[A-Za-z0-9_.-]{3,32}\Z",
                message="Use 3-32 letters, numbers, dots, underscores or hyphens."
            )
        ]
    )

    phone = StringField(
        "Phone Number",
        filters=[strip_text]
    )

    password = PasswordField(
        "Password",
        validators=[
            Length(
                min=8,
                max=256,
                message="Use a password with 8-256 characters."
            )
        ]
    )

    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            EqualTo(
                "password",
                message="Passwords do not match. Enter the same password twice."
            )
        ]
    )

    def validate_phone(self, field):
        number = re.sub(r"[ ()-]", "", field.data)

        if len(field.data) > 32 or not re.fullmatch(
            r"\+?[0-9]{7,15}", number
        ):
            raise ValidationError(
                "Enter a phone number with 7 to 15 digits."
            )

        field.data = number


# Domain Lookup Form
class DomainForm(FlaskForm):

    domain = StringField(
        "Domain",
        filters=[strip_text],
        validators=[
            DataRequired(message="Please enter a domain."),
            Length(max=2048)
        ]
    )


# Website Scan Form
class ScanForm(FlaskForm):

    url = StringField(
        "Website URL",
        filters=[strip_text],
        validators=[
            DataRequired(message="Please enter a URL."),
            Length(max=2048)
        ]
    )

    consent = StringField("Consent")

    def validate_consent(self, field):
        if field.data != "1":
            raise ValidationError(
                "Please confirm you own this website or have permission to assess it."
            )