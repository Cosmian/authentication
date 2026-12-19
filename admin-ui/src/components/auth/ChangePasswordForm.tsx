import { Alert, Button, Form, Input } from "antd";
import { LockOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import React from "react";

/** Same rules as the server: see `validate_password_strength`. */
export const MIN_PASSWORD_LENGTH = 12;
const RETIRED_DEFAULT_PASSWORD = "change_me";

export interface ChangePasswordValues {
    totp_code?: string;
    new_password: string;
}

export interface ChangePasswordFormProps {
    /** Ask again for a TOTP code: the first one was already used to reach this step. */
    askTotp: boolean;
    submitting: boolean;
    onSubmit: (values: ChangePasswordValues) => Promise<void>;
    onBack: () => void;
}

/** Login step shown when the server answers `ChangePassword`: a new password, confirmed. */
export const ChangePasswordForm: React.FC<ChangePasswordFormProps> = ({ askTotp, submitting, onSubmit, onBack }) => (
    <Form onFinish={onSubmit} layout="vertical" autoComplete="off">
        <Alert
            type="warning"
            message="Choose a new password"
            description={`Your password must be changed before you can sign in. Use at least ${MIN_PASSWORD_LENGTH} characters, different from the current one.`}
            showIcon
            className="mb-4"
        />
        {askTotp && (
            <Form.Item
                name="totp_code"
                extra="Enter the current 6-digit code of your authenticator app again."
                rules={[
                    { required: true, message: "TOTP code is required" },
                    { pattern: /^\d{6}$/, message: "Code must be 6 digits" },
                ]}
            >
                <Input prefix={<SafetyCertificateOutlined />} placeholder="000000" size="large" maxLength={6} />
            </Form.Item>
        )}
        <Form.Item
            name="new_password"
            rules={[
                { required: true, message: "New password is required" },
                { min: MIN_PASSWORD_LENGTH, message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` },
                {
                    validator: (_, value: string | undefined) =>
                        value === RETIRED_DEFAULT_PASSWORD
                            ? Promise.reject(new Error(`Password must not be '${RETIRED_DEFAULT_PASSWORD}'`))
                            : Promise.resolve(),
                },
            ]}
        >
            <Input.Password prefix={<LockOutlined />} placeholder="New password" size="large" autoFocus />
        </Form.Item>
        <Form.Item
            name="confirm_password"
            dependencies={["new_password"]}
            rules={[
                { required: true, message: "Please confirm the new password" },
                ({ getFieldValue }) => ({
                    validator: (_, value: string | undefined) =>
                        !value || getFieldValue("new_password") === value
                            ? Promise.resolve()
                            : Promise.reject(new Error("Passwords do not match")),
                }),
            ]}
        >
            <Input.Password prefix={<LockOutlined />} placeholder="Confirm new password" size="large" />
        </Form.Item>
        <Form.Item>
            <Button type="primary" htmlType="submit" block size="large" loading={submitting}>
                Change password and log in
            </Button>
        </Form.Item>
        <Button type="link" block onClick={onBack}>
            Back to login
        </Button>
    </Form>
);
