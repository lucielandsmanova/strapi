import { subject as asSubject } from '@casl/ability';
import {
  defaults,
  omit,
  isArray,
  isEmpty,
  uniq,
  intersection,
  pick,
  getOr,
  isObject,
  isPlainObject,
  cloneDeep,
} from 'lodash/fp';

import type { UID } from '@strapi/types';

import {
  contentTypes,
  traverseEntity,
  sanitize,
  async,
  traverse,
  createModelCache,
} from '@strapi/utils';
import adminConstants from '../../constants';
import { createPermissionFieldsCache } from './permission-fields';
import { ADMIN_USER_ALLOWED_FIELDS } from '../../../domain/user';

const {
  visitors: { removePassword, removePrivate, expandWildcardPopulate },
} = sanitize;

const {
  constants,
  isScalarAttribute,
  getNonVisibleAttributes,
  getNonWritableAttributes,
  getWritableAttributes,
  isMorphToRelationalAttribute,
} = contentTypes;
const {
  ID_ATTRIBUTE,
  DOC_ID_ATTRIBUTE,
  CREATED_AT_ATTRIBUTE,
  UPDATED_AT_ATTRIBUTE,
  PUBLISHED_AT_ATTRIBUTE,
  CREATED_BY_ATTRIBUTE,
  UPDATED_BY_ATTRIBUTE,
} = constants;

const { READ_ACTION } = adminConstants;

const COMPONENT_FIELDS = ['__component'];
const STATIC_FIELDS = [ID_ATTRIBUTE, DOC_ID_ATTRIBUTE];

export default ({ action, ability, model }: any) => {
  const schema = strapi.getModel(model);

  const { removeDisallowedFields } = sanitize.visitors;

  // Create request-scoped model cache to avoid redundant getModel() calls
  const modelCache = createModelCache(strapi.getModel.bind(strapi));

  const ctx = {
    schema,
    getModel: modelCache.getModel,
  };

  const createSanitizeQuery = (options = {} as any) => {
    const { fields } = options;

    // TODO: sanitize relations to admin users in all sanitizers
    const permittedFields = fields.shouldIncludeAll ? null : getQueryFields(fields.permitted);

    const createSanitizeFilters = (ctx: any) =>
      async.pipe(
        traverse.traverseQueryFilters(removeDisallowedFields(permittedFields), ctx),
        traverse.traverseQueryFilters(omitDisallowedAdminUserFields, ctx),
        traverse.traverseQueryFilters(omitHiddenFields, ctx),
        traverse.traverseQueryFilters(removePassword, ctx),
        traverse.traverseQueryFilters(({ key, value }, { remove }) => {
          if (isObject(value) && isEmpty(value)) {
            remove(key);
          }
        }, ctx)
      );

    const createSanitizeSort = (ctx: any) =>
      async.pipe(
        traverse.traverseQuerySort(removeDisallowedFields(permittedFields), ctx),
        traverse.traverseQuerySort(omitDisallowedAdminUserFields, ctx),
        traverse.traverseQuerySort(omitHiddenFields, ctx),
        traverse.traverseQuerySort(removePassword, ctx),
        traverse.traverseQuerySort(({ key, attribute, value }, { remove }) => {
          if (!isScalarAttribute(attribute) && isEmpty(value)) {
            remove(key);
          }
        }, ctx)
      );

    const createSanitizeFields = (ctx: any) =>
      async.pipe(
        traverse.traverseQueryFields(removeDisallowedFields(permittedFields), ctx),
        traverse.traverseQueryFields(omitHiddenFields, ctx),
        traverse.traverseQueryFields(removePassword, ctx)
      );

    const sanitizeFilters = createSanitizeFilters(ctx);
    const sanitizeSort = createSanitizeSort(ctx);
    const sanitizeFields = createSanitizeFields(ctx);

    /** Sanitize nested filters, sort, and fields inside populate. */
    const sanitizeNestedPopulate = async (
      { key, value, schema, attribute, getModel }: any,
      { set }: any
    ) => {
      if (attribute) {
        return;
      }

      const nestedCtx = { schema, getModel };

      if (key === 'sort') {
        const sanitizedSort = await createSanitizeSort(nestedCtx)(value);
        set(key, sanitizedSort);
      }

      if (key === 'filters') {
        const sanitizedFilters = await createSanitizeFilters(nestedCtx)(value);
        set(key, sanitizedFilters);
      }

      if (key === 'fields') {
        const sanitizedFields = await createSanitizeFields(nestedCtx)(value);
        set(key, sanitizedFields);
      }
    };

    const sanitizePopulate = async.pipe(
      traverse.traverseQueryPopulate(expandWildcardPopulate, ctx),
      traverse.traverseQueryPopulate(removeDisallowedFields(permittedFields), ctx),
      traverse.traverseQueryPopulate(omitDisallowedAdminUserFields, ctx),
      traverse.traverseQueryPopulate(omitHiddenFields, ctx),
      traverse.traverseQueryPopulate(removePassword, ctx),
      traverse.traverseQueryPopulate(sanitizeNestedPopulate, ctx)
    );

    return async (query: any) => {
      const sanitizedQuery = cloneDeep(query);

      const [sanitizedFilters, sanitizedSort, sanitizedPopulate, sanitizedFields] =
        await Promise.all([
          query.filters ? sanitizeFilters(query.filters) : undefined,
          query.sort ? sanitizeSort(query.sort) : undefined,
          query.populate ? sanitizePopulate(query.populate) : undefined,
          query.fields ? sanitizeFields(query.fields) : undefined,
        ]);

      if (sanitizedFilters !== undefined) sanitizedQuery.filters = sanitizedFilters;
      if (sanitizedSort !== undefined) sanitizedQuery.sort = sanitizedSort;
      if (sanitizedPopulate !== undefined) sanitizedQuery.populate = sanitizedPopulate;
      if (sanitizedFields !== undefined) sanitizedQuery.fields = sanitizedFields;

      return sanitizedQuery;
    };
  };

  const createSanitizeOutput = (options = {} as any) => {
    const { fields, getPermissionFields, outputSchema = schema } = options;
    const outputCtx = {
      schema: outputSchema,
      getModel: modelCache.getModel,
    };

    const permittedFields = fields.shouldIncludeAll
      ? null
      : getOutputFields(fields.permitted, outputSchema);

    const sanitizeOutputForSubject = async (
      value: unknown,
      subjectUid: string
    ): Promise<unknown> => {
      if (Array.isArray(value)) {
        return Promise.all(value.map((entry) => sanitizeOutputForSubject(entry, subjectUid)));
      }

      if (value === undefined || value === null || isObject(value) === false) {
        return value;
      }

      const targetSchema = modelCache.getModel(subjectUid);
      const subject = asSubject(subjectUid, value);

      // Relation target fields are output data: gate them with target read permissions,
      // not with the parent mutation action that happened to return this payload.
      const targetFields = getPermissionFieldsForActions(
        getPermissionFields,
        READ_ACTION,
        subject,
        subjectUid
      );

      const sanitizeTargetOutput = createSanitizeOutput({
        fields: {
          shouldIncludeAll: targetFields.shouldIncludeAll,
          permitted: targetFields.permittedFields,
          hasAtLeastOneRegistered: targetFields.hasAtLeastOneRegistered,
        },
        getPermissionFields,
        outputSchema: targetSchema,
      });

      return sanitizeTargetOutput(value as any);
    };

    return async.pipe(
      // Remove fields hidden from the admin
      traverseEntity(omitHiddenFields, outputCtx),
      // Remove private fields
      traverseEntity(removePrivate, outputCtx),
      // Remove unallowed fields from admin::user relations
      traverseEntity(pickAllowedAdminUserFields, outputCtx),
      // Sanitize populated relations with their target content type permissions
      traverseEntity(sanitizeRelationOutput(sanitizeOutputForSubject), outputCtx),
      // Remove not allowed fields (RBAC)
      traverseEntity(removeDisallowedFields(permittedFields), outputCtx),
      // Remove all fields of type 'password'
      sanitize.sanitizers.sanitizePasswords({
        schema: outputSchema,
        getModel(uid: string) {
          return strapi.getModel(uid as UID.Schema);
        },
      })
    );
  };

  const createSanitizeInput = (options = {} as any) => {
    const { fields } = options;

    const permittedFields = fields.shouldIncludeAll ? null : getInputFields(fields.permitted);

    return async.pipe(
      // Remove fields hidden from the admin
      traverseEntity(omitHiddenFields, ctx),
      // Remove not allowed fields (RBAC)
      traverseEntity(removeDisallowedFields(permittedFields), ctx),
      // Remove roles from createdBy & updatedBy fields
      omitCreatorRoles
    );
  };

  const wrapSanitize = (createSanitizeFunction: any) => {
    const { getPermissionFields } = createPermissionFieldsCache(ability);

    const wrappedSanitize = async (data: unknown, options = {} as any): Promise<unknown> => {
      if (isArray(data)) {
        return Promise.all(data.map((entity: unknown) => wrappedSanitize(entity, options)));
      }

      const { subject, action: actionOverride } = getDefaultOptions(data, options);

      const { permittedFields, hasAtLeastOneRegistered, shouldIncludeAll } = getPermissionFields(
        actionOverride,
        subject
      );

      const sanitizeOptions = {
        ...options,
        getPermissionFields,
        fields: {
          shouldIncludeAll,
          permitted: permittedFields,
          hasAtLeastOneRegistered,
        },
      };

      const sanitizeFunction = createSanitizeFunction(sanitizeOptions);

      return sanitizeFunction(data);
    };

    return wrappedSanitize;
  };

  const getDefaultOptions = (data: any, options: unknown) => {
    return defaults({ subject: asSubject(model, data), action }, options);
  };

  /**
   * Omit creator fields' (createdBy & updatedBy) roles from the admin API responses
   */
  const omitCreatorRoles = omit([`${CREATED_BY_ATTRIBUTE}.roles`, `${UPDATED_BY_ATTRIBUTE}.roles`]);

  /**
   * Visitor used to remove hidden fields from the admin API responses
   */
  const omitHiddenFields = ({ key, schema }: any, { remove }: any) => {
    const isHidden = getOr(false, ['config', 'attributes', key, 'hidden'], schema);

    if (isHidden) {
      remove(key);
    }
  };

  /**
   * Visitor used to only select needed fields from the admin users entities & avoid leaking sensitive information
   */
  const pickAllowedAdminUserFields = ({ attribute, key, value }: any, { set }: any) => {
    const pickAllowedFields = pick(ADMIN_USER_ALLOWED_FIELDS);
    if (!attribute) {
      return;
    }

    if (attribute.type === 'relation' && attribute.target === 'admin::user' && value) {
      if (Array.isArray(value)) {
        set(key, value.map(pickAllowedFields));
      } else {
        set(key, pickAllowedFields(value));
      }
    }
  };

  const getActionProvider = () => {
    if (typeof strapi.service === 'function') {
      return strapi.service('admin::permission').actionProvider;
    }

    return strapi.admin.services.permission.actionProvider;
  };

  const getActionsForSubject = (actionUid: string, subjectUid: string) => {
    const aliases = getActionProvider().unstable_aliases(actionUid, subjectUid);

    return [actionUid, ...aliases];
  };

  const getPermissionFieldsForActions = (
    getPermissionFields: any,
    actionUid: string,
    subject: any,
    subjectUid: string
  ) => {
    const actionResults = getActionsForSubject(actionUid, subjectUid)
      .filter((actionForSubject) => ability.can(actionForSubject, subject))
      .map((actionForSubject) => getPermissionFields(actionForSubject, subject));

    const shouldIncludeAll = actionResults.some((result) => result.shouldIncludeAll === true);

    return {
      permittedFields: shouldIncludeAll
        ? []
        : uniq(actionResults.flatMap((result) => result.permittedFields)),
      hasAtLeastOneRegistered: actionResults.some(
        (result) => result.hasAtLeastOneRegistered === true
      ),
      shouldIncludeAll,
    };
  };

  const canReadTarget = (targetUid?: string, value?: unknown) => {
    if (targetUid === undefined || targetUid === null || targetUid === '') {
      return false;
    }

    const subject = value !== undefined && value !== null ? asSubject(targetUid, value) : targetUid;

    return getActionsForSubject(READ_ACTION, targetUid).some((readAction) =>
      ability.can(readAction, subject)
    );
  };

  const sanitizeRelationOutput =
    (sanitizeOutputForSubject: (value: unknown, subjectUid: string) => Promise<unknown>) =>
    async ({ key, value, attribute }: any, { remove, set }: any) => {
      if (attribute === undefined || attribute === null || attribute.type !== 'relation') {
        return;
      }

      if (isCreatorRelation(key)) {
        return;
      }

      if (isMorphToRelationalAttribute(attribute)) {
        if (Array.isArray(value)) {
          const sanitizedRelations = await Promise.all(
            value.map(async (element) => {
              const targetUid = element?.__type;

              if (targetUid === undefined || targetUid === null || targetUid === '') {
                return undefined;
              }

              if (canReadTarget(targetUid, element) === false) {
                return getRelationIdentity(element, { includeType: true });
              }

              return sanitizeOutputForSubject(element, targetUid);
            })
          );

          set(
            key,
            sanitizedRelations.filter((relation) => relation !== undefined)
          );
          return;
        }

        const targetUid = value?.__type;

        if (targetUid === undefined || targetUid === null || targetUid === '') {
          remove(key);
          return;
        }

        if (canReadTarget(targetUid, value) === false) {
          const identity = getRelationIdentity(value, { includeType: true });

          if (identity === undefined) {
            remove(key);
            return;
          }

          set(key, identity);
          return;
        }

        set(key, await sanitizeOutputForSubject(value, targetUid));
        return;
      }

      const targetUid = attribute.target;

      if (
        targetUid !== undefined &&
        targetUid !== null &&
        targetUid !== '' &&
        canReadTarget(targetUid, value) === true
      ) {
        set(key, await sanitizeOutputForSubject(value, targetUid));
        return;
      }

      if (isCountOnlyRelation(value)) {
        remove(key);
        return;
      }

      if (Array.isArray(value)) {
        set(
          key,
          value
            .map((relation) => getRelationIdentity(relation))
            .filter((relation) => relation !== undefined)
        );
        return;
      }

      const identity = getRelationIdentity(value);

      if (identity === undefined) {
        remove(key);
        return;
      }

      set(key, identity);
    };

  const getRelationIdentity = (
    value: unknown,
    { includeType = false }: { includeType?: boolean } = {}
  ) => {
    if (value === undefined || value === null || isObject(value) === false) {
      return undefined;
    }

    const identity = pick(
      includeType ? [ID_ATTRIBUTE, '__type'] : [ID_ATTRIBUTE],
      value as Record<string, unknown>
    );

    if (identity[ID_ATTRIBUTE] === undefined) {
      return undefined;
    }

    return identity;
  };

  const isCountOnlyRelation = (value: unknown) => {
    return (
      isPlainObject(value) &&
      Object.keys(value as Record<string, unknown>).length === 1 &&
      typeof (value as { count?: unknown }).count === 'number'
    );
  };

  /**
   * Visitor used to omit disallowed fields from the admin users entities & avoid leaking sensitive information
   */
  const omitDisallowedAdminUserFields = ({ key, attribute, schema }: any, { remove }: any) => {
    if (schema.uid === 'admin::user' && attribute && !ADMIN_USER_ALLOWED_FIELDS.includes(key)) {
      remove(key);
    }
  };

  const isCreatorRelation = (key: string) => {
    return [CREATED_BY_ATTRIBUTE, UPDATED_BY_ATTRIBUTE].includes(key);
  };

  const getInputFields = (fields = []) => {
    const nonVisibleAttributes = getNonVisibleAttributes(schema);
    const writableAttributes = getWritableAttributes(schema);

    const nonVisibleWritableAttributes = intersection(nonVisibleAttributes, writableAttributes);

    return uniq([...fields, ...COMPONENT_FIELDS, ...nonVisibleWritableAttributes]);
  };

  const getOutputFields = (fields = [], outputSchema = schema) => {
    const nonWritableAttributes = getNonWritableAttributes(outputSchema);
    const nonVisibleAttributes = getNonVisibleAttributes(outputSchema);

    return uniq([
      ...fields,
      ...STATIC_FIELDS,
      ...COMPONENT_FIELDS,
      ...nonWritableAttributes,
      ...nonVisibleAttributes,
      CREATED_AT_ATTRIBUTE,
      UPDATED_AT_ATTRIBUTE,
    ]);
  };

  const getQueryFields = (fields = []) => {
    const nonVisibleAttributes = getNonVisibleAttributes(schema);
    const writableAttributes = getWritableAttributes(schema);

    const nonVisibleWritableAttributes = intersection(nonVisibleAttributes, writableAttributes);

    return uniq([
      ...fields,
      ...STATIC_FIELDS,
      ...COMPONENT_FIELDS,
      ...nonVisibleWritableAttributes,
      CREATED_AT_ATTRIBUTE,
      UPDATED_AT_ATTRIBUTE,
      PUBLISHED_AT_ATTRIBUTE,
      CREATED_BY_ATTRIBUTE,
      UPDATED_BY_ATTRIBUTE,
    ]);
  };

  return {
    sanitizeOutput: wrapSanitize(createSanitizeOutput),
    sanitizeInput: wrapSanitize(createSanitizeInput),
    sanitizeQuery: wrapSanitize(createSanitizeQuery),
  };
};
