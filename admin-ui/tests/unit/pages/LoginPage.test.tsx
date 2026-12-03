import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { LoginResult } from "../../../src/contexts/AuthContext";
import LoginPage from "../../../src/pages/LoginPage";

const login = vi.fn<(username: string, password: string, totpCode?: string, newPassword?: string) => Promise<LoginResult>>();

vi.mock("../../../src/contexts/AuthContext", () => ({
    useAuth: () => ({ isAuthenticated: false, loading: false, login }),
}));

vi.mock("../../../src/contexts/ThemeProvider", () => ({
    useTheme: () => ({ branding: { loginTitle: "Auth", loginSubtitle: "" } }),
}));

const NEW_PASSWORD = "a-brand-new-password";

function fill(placeholder: string, value: string): void {
    fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
}

async function submitCredentials(): Promise<void> {
    render(
        <MemoryRouter>
            <LoginPage />
        </MemoryRouter>,
    );
    fill("Username", "admin");
    fill("Password", "generated-password");
    fireEvent.click(screen.getByRole("button", { name: /login/i }));
    await screen.findByText("Choose a new password");
}

describe("LoginPage forced password change", () => {
    beforeEach(() => {
        login.mockReset();
    });

    it("asks for a new password when the server answers ChangePassword, and resends the login with it", async () => {
        login.mockResolvedValueOnce({ status: "change_password" }).mockResolvedValueOnce({ status: "authenticated" });
        await submitCredentials();

        fill("New password", NEW_PASSWORD);
        fill("Confirm new password", NEW_PASSWORD);
        fireEvent.click(screen.getByRole("button", { name: /change password and log in/i }));

        await waitFor(() => expect(login).toHaveBeenCalledTimes(2));
        expect(login).toHaveBeenLastCalledWith("admin", "generated-password", undefined, NEW_PASSWORD);
    });

    it("rejects a weak or unconfirmed password without calling the server", async () => {
        login.mockResolvedValueOnce({ status: "change_password" });
        await submitCredentials();

        fill("New password", "short");
        fill("Confirm new password", "other");
        fireEvent.click(screen.getByRole("button", { name: /change password and log in/i }));

        await screen.findByText("Password must be at least 12 characters");
        expect(login).toHaveBeenCalledTimes(1);
    });

    it("sends the TOTP code first, then asks again for a fresh code with the new password", async () => {
        login
            .mockResolvedValueOnce({ status: "totp_required" })
            .mockResolvedValueOnce({ status: "change_password" })
            .mockResolvedValueOnce({ status: "authenticated" });
        render(
            <MemoryRouter>
                <LoginPage />
            </MemoryRouter>,
        );
        fill("Username", "admin");
        fill("Password", "generated-password");
        fireEvent.click(screen.getByRole("button", { name: /login/i }));
        await screen.findByText("Two-factor authentication required");
        fill("000000", "123456");
        fireEvent.click(screen.getByRole("button", { name: /verify/i }));
        await screen.findByText("Choose a new password");

        fill("000000", "654321");
        fill("New password", NEW_PASSWORD);
        fill("Confirm new password", NEW_PASSWORD);
        fireEvent.click(screen.getByRole("button", { name: /change password and log in/i }));

        await waitFor(() => expect(login).toHaveBeenCalledTimes(3));
        expect(login).toHaveBeenLastCalledWith("admin", "generated-password", "654321", NEW_PASSWORD);
    });
});
