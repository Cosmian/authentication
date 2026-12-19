import { render, screen, act, fireEvent, waitFor } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { RealmFormDrawer } from "../../../../src/components/realms/RealmFormDrawer";
import type { Realm } from "../../../../src/types/api";

vi.mock("../../../../src/contexts/AuthContext", () => ({
    useAuth: () => ({
        isAuthenticated: true,
        username: "admin",
        serverUrl: "",
        loading: false,
        sessionId: null,
        exp: null,
        login: vi.fn(),
        logout: vi.fn(),
    }),
}));

const existingRealm: Realm = {
    id: "test-realm",
    auth_params: {
        username_password_params: { allow_expired_passwords: false },
        jwt_params: null,
        totp_params: { algorithm: "SHA1", step: 30 },
    },
    session_max_age_seconds: 3600,
    session_max_stale_age_seconds: 1800,
};

describe("RealmFormDrawer", () => {
    beforeEach(() => {
        vi.restoreAllMocks();
    });

    it("should render create mode when realm is null", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        expect(screen.getByText("Create Realm")).toBeInTheDocument();
        expect(screen.getByLabelText("Realm ID")).not.toBeDisabled();
    });

    it("should render edit mode with realm data", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        expect(screen.getByText("Edit Realm: test-realm")).toBeInTheDocument();
        expect(screen.getByLabelText("Realm ID")).toBeDisabled();
    });

    it("should show auth method checkboxes", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        expect(screen.getByText("Username / Password")).toBeInTheDocument();
        expect(screen.getByText("JWT / OIDC")).toBeInTheDocument();
        // 2FA only exists for admin logins, so a new realm has no TOTP settings.
        expect(screen.queryByText("TOTP (Two-Factor)")).not.toBeInTheDocument();
    });

    it("should offer TOTP settings for the admin realm only", async () => {
        const { unmount } = render(
            <RealmFormDrawer open={true} realm={{ ...existingRealm, id: "_" }} onClose={vi.fn()} onSuccess={vi.fn()} />,
        );
        expect(await screen.findByRole("checkbox", { name: "TOTP (Two-Factor)" })).toBeChecked();
        unmount();

        render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        await screen.findByText("Edit Realm: test-realm");
        expect(screen.queryByText("TOTP (Two-Factor)")).not.toBeInTheDocument();
    });

    it("should not let the admin realm allow expired passwords, and never send it as true", async () => {
        const adminRealm: Realm = {
            ...existingRealm,
            id: "_",
            auth_params: { ...existingRealm.auth_params, username_password_params: { allow_expired_passwords: true } },
        };
        const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(JSON.stringify(adminRealm), { status: 200 }));
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={adminRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });
        expect(await screen.findByRole("checkbox", { name: "Allow expired passwords" })).toBeDisabled();

        await act(async () => {
            fireEvent.change(screen.getByLabelText("Session Max Age (seconds)"), { target: { value: "7200" } });
        });
        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        await waitFor(() => expect(saveBtn[saveBtn.length - 1]).not.toBeDisabled());
        await act(async () => {
            fireEvent.click(saveBtn[saveBtn.length - 1]);
        });

        await waitFor(() => expect(fetchSpy).toHaveBeenCalled());
        const sent = JSON.parse(fetchSpy.mock.calls[0][1]?.body as string) as Realm;
        expect(sent.auth_params.username_password_params).toEqual({ allow_expired_passwords: false });
    });

    it("should still let another realm allow expired passwords", async () => {
        render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        expect(await screen.findByRole("checkbox", { name: "Allow expired passwords" })).toBeEnabled();
    });

    it("should keep the stored TOTP settings of another realm when saving it", async () => {
        const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(JSON.stringify(existingRealm), { status: 200 }));
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });
        await act(async () => {
            fireEvent.change(screen.getByLabelText("Session Max Age (seconds)"), { target: { value: "7200" } });
        });
        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        await waitFor(() => expect(saveBtn[saveBtn.length - 1]).not.toBeDisabled());
        await act(async () => {
            fireEvent.click(saveBtn[saveBtn.length - 1]);
        });

        await waitFor(() => expect(fetchSpy).toHaveBeenCalled());
        const sent = JSON.parse(fetchSpy.mock.calls[0][1]?.body as string) as Realm;
        expect(sent.auth_params.totp_params).toEqual({ algorithm: "SHA1", step: 30 });
    });

    it("should call onClose when the drawer close icon is clicked", async () => {
        const onClose = vi.fn();
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={onClose} onSuccess={vi.fn()} />);
        });

        // The Cancel button was removed; drawer is closed via the Ant Design close icon.
        fireEvent.click(screen.getByRole("button", { name: "Close" }));
        expect(onClose).toHaveBeenCalled();
    });

    it("should call API and onSuccess on valid create submission", async () => {
        const onSuccess = vi.fn();
        vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(JSON.stringify({ id: "new-realm" }), { status: 201 }));

        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={vi.fn()} onSuccess={onSuccess} />);
        });

        // Fill required field — this triggers form validation and enables the submit button.
        const idInput = screen.getByLabelText("Realm ID");
        fireEvent.change(idInput, { target: { value: "new-realm" } });

        // Wait for canSubmit to become true (async validateFields resolves).
        const createBtn = screen.getAllByRole("button", { name: "Create" });
        const submitBtn = createBtn[createBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());

        fireEvent.click(submitBtn);

        await waitFor(() => expect(onSuccess).toHaveBeenCalled());
    });

    it("should treat a realm whose totp_params the server omitted as not using TOTP", async () => {
        // The server drops `totp_params` from its JSON when unset, rather than sending null.
        const withoutTotp: Realm = {
            ...existingRealm,
            id: "_",
            auth_params: { username_password_params: { allow_expired_passwords: false }, jwt_params: null },
        };
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={withoutTotp} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        expect(screen.getByRole("checkbox", { name: "TOTP (Two-Factor)" })).not.toBeChecked();
        const buttons = screen.getAllByRole("button", { name: "Save" });
        expect(buttons[buttons.length - 1]).toBeDisabled();
    });

    it("should not render when open is false", () => {
        render(<RealmFormDrawer open={false} realm={null} onClose={vi.fn()} onSuccess={vi.fn()} />);

        expect(screen.queryByText("Create Realm")).not.toBeInTheDocument();
    });

    it("should disable the submit button when Realm ID is empty", async () => {
        const onSuccess = vi.fn();
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={vi.fn()} onSuccess={onSuccess} />);
        });

        // Button starts disabled when the required Realm ID field is empty.
        const createBtn = screen.getAllByRole("button", { name: "Create" });
        const submitBtn = createBtn[createBtn.length - 1];
        await waitFor(() => expect(submitBtn).toBeDisabled());
        expect(onSuccess).not.toHaveBeenCalled();
    });

    it("should not call onSuccess when the API returns an error", async () => {
        const onSuccess = vi.fn();
        const fetchSpy = vi
            .spyOn(globalThis, "fetch")
            .mockResolvedValueOnce(new Response(JSON.stringify({ message: "Internal Server Error" }), { status: 500 }));

        await act(async () => {
            render(<RealmFormDrawer open={true} realm={null} onClose={vi.fn()} onSuccess={onSuccess} />);
        });

        // Fill required field.
        const idInput = screen.getByLabelText("Realm ID");
        fireEvent.change(idInput, { target: { value: "new-realm" } });

        // Wait for the submit button to be enabled.
        const createBtn = screen.getAllByRole("button", { name: "Create" });
        const submitBtn = createBtn[createBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());

        // Submit.
        await act(async () => {
            fireEvent.click(submitBtn);
        });

        // Wait for the fetch to be called (form submitted and API was hit).
        await waitFor(() => expect(fetchSpy).toHaveBeenCalled());

        // The API failed, so onSuccess must NOT have been called.
        expect(onSuccess).not.toHaveBeenCalled();
    });

    it("should call API with PUT and invoke onSuccess in edit mode", async () => {
        const onSuccess = vi.fn();
        const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(JSON.stringify(existingRealm), { status: 200 }));

        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={onSuccess} />);
        });

        // Trigger a change so the form becomes dirty and Save is enabled.
        const sessionInput = screen.getByLabelText("Session Max Age (seconds)");
        await act(async () => {
            fireEvent.change(sessionInput, { target: { value: "7200" } });
        });

        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        const submitBtn = saveBtn[saveBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());

        await act(async () => {
            fireEvent.click(submitBtn);
        });

        await waitFor(() => expect(onSuccess).toHaveBeenCalled());

        // The request must have used the PUT method.
        expect(fetchSpy).toHaveBeenCalledWith(expect.stringContaining(existingRealm.id), expect.objectContaining({ method: "PUT" }));
    });

    it("should show the server's reason and call onForbidden when a save is refused with 403", async () => {
        const onForbidden = vi.fn();
        const onSuccess = vi.fn();
        vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
            new Response(JSON.stringify("Only administrators of realm 'test-realm' can update it"), { status: 403 }),
        );

        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={onSuccess} onForbidden={onForbidden} />);
        });
        await act(async () => {
            fireEvent.change(screen.getByLabelText("Session Max Age (seconds)"), { target: { value: "7200" } });
        });
        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        const submitBtn = saveBtn[saveBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());
        await act(async () => {
            fireEvent.click(submitBtn);
        });

        await waitFor(() => expect(onForbidden).toHaveBeenCalledTimes(1));
        expect(screen.getByText("Only administrators of realm 'test-realm' can update it")).toBeInTheDocument();
        expect(onSuccess).not.toHaveBeenCalled();
    });

    it("edit mode: button is disabled initially (form matches original)", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        const submitBtn = saveBtn[saveBtn.length - 1];
        // Nothing has been changed — button must be disabled
        await waitFor(() => expect(submitBtn).toBeDisabled());
    });

    it("edit mode: button is enabled after changing a field", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        // Change the session lifetime field
        await act(async () => {
            fireEvent.change(screen.getByLabelText("Session Max Age (seconds)"), {
                target: { value: "7200" },
            });
        });

        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        const submitBtn = saveBtn[saveBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());
    });

    it("edit mode: button is disabled again after reverting change", async () => {
        await act(async () => {
            render(<RealmFormDrawer open={true} realm={existingRealm} onClose={vi.fn()} onSuccess={vi.fn()} />);
        });

        const sessionInput = screen.getByLabelText("Session Max Age (seconds)");

        // Change
        await act(async () => {
            fireEvent.change(sessionInput, { target: { value: "7200" } });
        });
        const saveBtn = screen.getAllByRole("button", { name: "Save" });
        const submitBtn = saveBtn[saveBtn.length - 1];
        await waitFor(() => expect(submitBtn).not.toBeDisabled());

        // Revert to original
        await act(async () => {
            fireEvent.change(sessionInput, {
                target: { value: String(existingRealm.session_max_age_seconds) },
            });
        });
        await waitFor(() => expect(submitBtn).toBeDisabled());
    });
});
