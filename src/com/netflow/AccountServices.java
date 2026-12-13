package com.netflow;

import java.util.List;
import java.util.Optional;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Login/sign-up and user management rules. */
final class AccountServices {
    private AccountServices() { }

    // ===== AuthService (was AuthService.java) =====
    static final class AuthService {
        private final Repository repo;

        AuthService(Repository repo) { this.repo = repo; }

        /** Returns the user on success, empty on bad credentials. Throws if the account is disabled. */
        Optional<User> login(String email, String password) {
            String mail = email == null ? "" : email.strip().toLowerCase();
            Optional<User> found = repo.findUserByEmail(mail)
                    .filter(u -> Security.matches(u.salt(), password, u.passwordHash()));
            if (found.isPresent() && !found.get().active()) {
                throw new IllegalStateException("This account has been disabled. Contact an administrator.");
            }
            return found;
        }

        User signup(String name, String email, String password, Role role) {
            String cleanName = Validate.text(name, "Name", 60);
            String mail = Validate.email(email);
            checkPassword(password);
            if (repo.findUserByEmail(mail).isPresent()) {
                throw new IllegalArgumentException("An account with this email already exists");
            }
            String salt = Security.newSalt();
            return repo.insert(new User(0, cleanName, mail, salt, Security.hash(salt, password), role, true));
        }

        void checkPassword(String password) {
            int min = repo.settings().minPasswordLen();
            if (password == null || password.length() < min) {
                throw new IllegalArgumentException("Password must be at least " + min + " characters");
            }
        }

        void changePassword(User user, String oldPassword, String newPassword) {
            if (!Security.matches(user.salt(), oldPassword, user.passwordHash())) {
                throw new IllegalArgumentException("Current password is incorrect");
            }
            setPassword(user, newPassword);
        }

        void setPassword(User user, String newPassword) {
            checkPassword(newPassword);
            String salt = Security.newSalt();
            repo.update(user.withPassword(salt, Security.hash(salt, newPassword)));
        }
    }

    // ===== UserService (was UserService.java) =====
    static final class UserService {
        private final Repository repo;
        private final AuthService auth;

        UserService(Repository repo, AuthService auth) { this.repo = repo; this.auth = auth; }

        List<User> all() { return repo.users(); }

        User require(int id) {
            return repo.findUser(id).orElseThrow(() -> new IllegalArgumentException("No user with id " + id));
        }

        User add(String name, String email, String password, Role role) { return auth.signup(name, email, password, role); }

        User rename(User u, String name) {
            User updated = u.withName(Validate.text(name, "Name", 60));
            repo.update(updated);
            return updated;
        }

        User setRole(int id, Role role) {
            User u = require(id);
            if (u.role() == Role.ADMIN && role != Role.ADMIN) ensureAnotherAdmin(u);
            User updated = u.withRole(role);
            repo.update(updated);
            return updated;
        }

        User setActive(int id, boolean active, User actor) {
            User u = require(id);
            if (!active) {
                if (u.id() == actor.id()) throw new IllegalStateException("You cannot disable your own account");
                if (u.role() == Role.ADMIN) ensureAnotherAdmin(u);
            }
            User updated = u.withActive(active);
            repo.update(updated);
            return updated;
        }

        void resetPassword(int id, String newPassword) { auth.setPassword(require(id), newPassword); }

        void delete(int id, User actor) {
            User u = require(id);
            if (u.id() == actor.id()) throw new IllegalStateException("You cannot delete your own account");
            if (u.role() == Role.ADMIN) ensureAnotherAdmin(u);
            repo.deleteUser(id);
        }

        private void ensureAnotherAdmin(User target) {
            if (!repo.hasOtherActiveAdmin(target.id())) {
                throw new IllegalStateException("There must be at least one active administrator");
            }
        }
    }
}
