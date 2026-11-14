from django.core.exceptions import ImproperlyConfigured
from guard_core.sync.decorators.base import BaseSecurityDecorator

from djangoapi_guard._initialization import InitializationMixin


class DecoratorBindingMixin(InitializationMixin):
    def _refuse_while_decorator_is_ambiguous(self) -> None:
        if self._decorator_ambiguity and self.config.fail_on_misconfiguration:
            raise ImproperlyConfigured(self._decorator_ambiguity)

    def _bind_decorator(self, decorator: BaseSecurityDecorator | None) -> None:
        self.guard_decorator = decorator
        self._decorator_adopted_automatically = False
        self._route_table_states.clear()
        self.route_resolver.context.guard_decorator = decorator
        if self.behavioral_processor:
            behavioral = self.behavioral_processor.context
            behavioral.guard_decorator = decorator
            if self.handler_initializer:
                behavioral.behavior_tracker = self.handler_initializer.behavior_tracker
        if self.response_factory:
            self.response_factory.context.guard_decorator = decorator
