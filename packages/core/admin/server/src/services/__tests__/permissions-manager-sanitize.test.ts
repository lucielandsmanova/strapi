import { AbilityBuilder, Ability } from '@casl/ability';
import { pick } from 'lodash/fp';
import sift from 'sift';
import createSanitizeHelpers from '../permission/permissions-manager/sanitize';

const READ_ACTION = 'plugin::content-manager.explorer.read';

const allowedOperations = [
  '$or',
  '$and',
  '$eq',
  '$ne',
  '$in',
  '$nin',
  '$lt',
  '$lte',
  '$gt',
  '$gte',
  '$exists',
  '$elemMatch',
];

const operations = pick(allowedOperations, sift);

const conditionsMatcher = (conditions: any) => {
  // @ts-expect-error
  return sift.createQueryTester(conditions, { operations });
};

const defineAbility = (register: any) => {
  const { can, build } = new AbilityBuilder(Ability);

  register(can);

  return build({ conditionsMatcher });
};

const fooModel = {
  uid: 'api::foo.foo',
  attributes: {
    a: {
      type: 'string',
    },
    b: {
      type: 'password',
    },
    c: {
      type: 'string',
    },
  },
  config: {
    attributes: {
      a: {
        hidden: true,
      },
    },
  },
};

const adminUserModel = {
  uid: 'admin::user',
  attributes: {
    id: { type: 'integer' },
    firstname: { type: 'string' },
    lastname: { type: 'string' },
    username: { type: 'string' },
    email: { type: 'email' },
    isActive: { type: 'boolean' },
    password: { type: 'password' },
    resetPasswordToken: { type: 'string' },
    registrationToken: { type: 'string' },
    blocked: { type: 'boolean' },
  },
  config: {
    attributes: {},
  },
};

const categoryModel = {
  uid: 'api::category.category',
  attributes: {
    id: { type: 'integer' },
    name: { type: 'string' },
    description: { type: 'text' },
    hidden: { type: 'string', private: true },
  },
  config: {
    attributes: {},
  },
};

const tagModel = {
  uid: 'api::tag.tag',
  attributes: {
    id: { type: 'integer' },
    name: { type: 'string' },
  },
  config: {
    attributes: {},
  },
};

const articleModel = {
  uid: 'api::article.article',
  attributes: {
    id: { type: 'integer' },
    title: { type: 'string' },
    content: { type: 'text' },
    category: { type: 'relation', relation: 'oneToOne', target: categoryModel.uid },
    categories: { type: 'relation', relation: 'oneToMany', target: categoryModel.uid },
    tags: { type: 'relation', relation: 'manyToMany', target: tagModel.uid },
    related: { type: 'relation', relation: 'morphToMany' },
    createdBy: { type: 'relation', relation: 'oneToOne', target: 'admin::user' },
    updatedBy: { type: 'relation', relation: 'oneToOne', target: 'admin::user' },
  },
  config: {
    attributes: {},
  },
};

const sanitizeHelpers = {
  sanitizeOutput: null,
  sanitizeInput: null,
  sanitizeQuery: null,
};

const models: Record<string, any> = {
  'api::foo.foo': fooModel,
  'admin::user': adminUserModel,
  'api::article.article': articleModel,
  'api::category.category': categoryModel,
  'api::tag.tag': tagModel,
};

const unstableAliases = jest.fn<string[], [string, string]>(() => []);

describe('Permissions Manager - Sanitize', () => {
  beforeAll(() => {
    global.strapi = {
      getModel(uid: string) {
        return models[uid] || fooModel;
      },
      admin: {
        services: {
          permission: {
            actionProvider: {
              unstable_aliases: unstableAliases,
            },
          },
        },
      },
    } as any;

    Object.assign(
      sanitizeHelpers,
      createSanitizeHelpers({
        action: 'read',
        model: fooModel,
        ability: defineAbility((can: any) => can('read', 'api::foo.foo')),
      })
    );
  });

  beforeEach(() => {
    unstableAliases.mockReset();
    unstableAliases.mockReturnValue([]);
  });

  describe('Sanitize Output', () => {
    it('Removes hidden fields', async () => {
      const data = { a: 'Foo', c: 'Bar' };
      // @ts-expect-error
      const result = await sanitizeHelpers.sanitizeOutput(data, { subject: fooModel.uid });

      expect(result).toEqual({ c: 'Bar' });
    });
  });

  describe('Sanitize Input', () => {
    it('Removes hidden fields', async () => {
      const data = { a: 'Foo', c: 'Bar' };
      // @ts-expect-error
      const result = await sanitizeHelpers.sanitizeInput(data, { subject: fooModel.uid });

      expect(result).toEqual({ c: 'Bar' });
    });
  });

  describe('Sanitize Query', () => {
    it('Removes hidden fields on filters, sort, populate and fields', async () => {
      const data = {
        filters: { a: 'Foo', c: 'Bar' },
        sort: { a: 'asc', c: 'desc' },
        populate: { a: true, c: true },
        fields: ['a', 'c'],
      };
      // @ts-expect-error
      const result = await sanitizeHelpers.sanitizeQuery(data, { subject: fooModel.uid });

      expect(result.filters).toEqual({ c: 'Bar' });
      expect(result.sort).toEqual({ c: 'desc' });
      expect(result.populate).toEqual({ c: true });
      expect(result.fields).toEqual([undefined, 'c']);
    });
  });

  describe('Sanitize Query removes sensitive admin::user fields in relations', () => {
    let articleSanitizeHelpers: any;

    beforeAll(() => {
      articleSanitizeHelpers = createSanitizeHelpers({
        action: 'read',
        model: articleModel.uid,
        ability: defineAbility((can: any) => can('read', 'api::article.article')),
      });
    });

    describe('Filters', () => {
      it('removes password field from createdBy filter', async () => {
        const query = {
          filters: {
            createdBy: {
              password: { $startsWith: '$2b$' },
              firstname: 'John',
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({ createdBy: { firstname: 'John' } });
      });

      it('removes resetPasswordToken from updatedBy filter', async () => {
        const query = {
          filters: {
            updatedBy: {
              resetPasswordToken: { $startsWith: 'abc' },
              lastname: 'Doe',
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({ updatedBy: { lastname: 'Doe' } });
      });

      it('removes registrationToken from createdBy filter', async () => {
        const query = {
          filters: {
            createdBy: {
              registrationToken: { $contains: 'token' },
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({});
      });

      it('removes blocked field from updatedBy filter', async () => {
        const query = {
          filters: {
            updatedBy: {
              blocked: true,
              firstname: 'Jane',
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({ updatedBy: { firstname: 'Jane' } });
      });

      it('keeps allowed fields', async () => {
        const query = {
          filters: {
            createdBy: {
              firstname: 'John',
              lastname: 'Doe',
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({
          createdBy: {
            firstname: 'John',
            lastname: 'Doe',
          },
        });
      });

      it('removes all sensitive fields, keeps only allowed ones', async () => {
        const query = {
          filters: {
            updatedBy: {
              password: { $startsWith: '$2b$' },
              resetPasswordToken: { $contains: 'reset' },
              registrationToken: { $contains: 'reg' },
              blocked: true,
              firstname: 'John',
              lastname: 'Doe',
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.filters).toEqual({
          updatedBy: {
            firstname: 'John',
            lastname: 'Doe',
          },
        });
      });
    });

    describe('Sort', () => {
      it('removes password from sort', async () => {
        const query = {
          sort: {
            createdBy: { password: 'asc', firstname: 'desc' },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.sort).toEqual({ createdBy: { firstname: 'desc' } });
      });

      it('removes resetPasswordToken from sort', async () => {
        const query = {
          sort: {
            updatedBy: { resetPasswordToken: 'desc' },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.sort).toEqual({});
      });

      it('keeps allowed fields in sort', async () => {
        const query = {
          sort: {
            createdBy: { firstname: 'asc' },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.sort).toEqual({ createdBy: { firstname: 'asc' } });
      });
    });

    describe('Populate', () => {
      it('removes sensitive fields from populate filters', async () => {
        const query = {
          populate: {
            createdBy: {
              filters: {
                password: { $startsWith: '$2b$' },
                firstname: 'John',
              },
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.populate.createdBy.filters).toEqual({ firstname: 'John' });
      });

      it('removes disallowed admin user fields from populate filters', async () => {
        const query = {
          populate: {
            updatedBy: {
              filters: {
                resetPasswordToken: { $contains: 'token' },
                blocked: true,
              },
            },
          },
        };

        const result = await articleSanitizeHelpers.sanitizeQuery(query, {
          subject: articleModel.uid,
        });

        expect(result.populate.updatedBy.filters).toEqual({});
      });
    });
  });

  describe('Sanitize Output removes relations to unreadable targets', () => {
    const createArticleSanitizeHelpers = (register: any) => {
      return createSanitizeHelpers({
        action: 'read',
        model: articleModel.uid,
        ability: defineAbility(register),
      });
    };

    it('returns identity-only to-one relation when parent field is readable and target content type is not readable', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Private Category',
            description: 'Private Description',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        category: {
          id: 1,
        },
      });
    });

    it('removes relation when parent relation field is not readable even if target content type is readable', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid, 'title');
        can(READ_ACTION, categoryModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Public Category',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
      });
    });

    it('removes to-many relation count object when target content type is not readable', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          categories: {
            count: 2,
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
      });
    });

    it('keeps relation when target content type is readable through direct read permission', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
        can(READ_ACTION, categoryModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Public Category',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        category: {
          id: 1,
          name: 'Public Category',
        },
      });
    });

    it('sanitizes readable relation with target field permissions', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
        can(READ_ACTION, categoryModel.uid, 'name');
        can(READ_ACTION, categoryModel.uid, 'hidden');
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Public Category',
            description: 'Restricted Description',
            hidden: 'secret',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        category: {
          id: 1,
          name: 'Public Category',
        },
      });
    });

    it('sanitizes relation fields when target content type is readable through an action alias', async () => {
      unstableAliases.mockImplementation((action: string, subject: string) => {
        if (action === READ_ACTION && subject === categoryModel.uid) {
          return ['plugin::custom.category-read'];
        }

        return [];
      });

      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
        can('plugin::custom.category-read', categoryModel.uid, 'name');
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Alias Category',
            description: 'Restricted Description',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        category: {
          id: 1,
          name: 'Alias Category',
        },
      });
    });

    it('returns identity-only entries for to-many relation when target content type is not readable', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          categories: [
            {
              id: 1,
              name: 'Private Category',
            },
            {
              id: 2,
              name: 'Another Private Category',
            },
          ],
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        categories: [{ id: 1 }, { id: 2 }],
      });
    });

    it('sanitizes morph relation elements by each element read permission', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
        can(READ_ACTION, categoryModel.uid, 'name');
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          related: [
            {
              __type: categoryModel.uid,
              id: 1,
              name: 'Readable Category',
              description: 'Restricted Description',
            },
            {
              __type: tagModel.uid,
              id: 2,
              name: 'Unreadable Tag',
            },
            {
              id: 3,
              name: 'Malformed Relation',
            },
          ],
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        related: [
          {
            __type: categoryModel.uid,
            id: 1,
            name: 'Readable Category',
          },
          {
            __type: tagModel.uid,
            id: 2,
          },
        ],
      });
    });

    it('removes private attributes from nested populated content', async () => {
      const articleSanitizeHelpers = createArticleSanitizeHelpers((can: any) => {
        can('read', articleModel.uid);
        can(READ_ACTION, categoryModel.uid);
      });

      const result = await articleSanitizeHelpers.sanitizeOutput(
        {
          id: 1,
          title: 'Test Article',
          category: {
            id: 1,
            name: 'Public Category',
            hidden: 'secret',
          },
        },
        { subject: articleModel.uid }
      );

      expect(result).toEqual({
        id: 1,
        title: 'Test Article',
        category: {
          id: 1,
          name: 'Public Category',
        },
      });
    });
  });

  describe('Sanitize Output removes sensitive admin::user fields', () => {
    let articleSanitizeHelpers: any;

    beforeAll(() => {
      articleSanitizeHelpers = createSanitizeHelpers({
        action: 'read',
        model: articleModel.uid,
        ability: defineAbility((can: any) => can('read', 'api::article.article')),
      });
    });

    it('removes sensitive fields from createdBy in output', async () => {
      const data = {
        id: 1,
        title: 'Test Article',
        createdBy: {
          id: 1,
          firstname: 'John',
          lastname: 'Doe',
          email: 'john@example.com',
          password: '$2b$hashedpassword',
          resetPasswordToken: 'secret-token',
          registrationToken: 'reg-token',
          blocked: false,
          isActive: true,
        },
      };

      const result = await articleSanitizeHelpers.sanitizeOutput(data, {
        subject: articleModel.uid,
      });

      expect(result.createdBy).toEqual({
        id: 1,
        firstname: 'John',
        lastname: 'Doe',
        email: 'john@example.com',
        isActive: true,
      });
      expect(result.createdBy.password).toBeUndefined();
      expect(result.createdBy.resetPasswordToken).toBeUndefined();
      expect(result.createdBy.registrationToken).toBeUndefined();
      expect(result.createdBy.blocked).toBeUndefined();
    });

    it('removes sensitive fields from updatedBy in output', async () => {
      const data = {
        id: 1,
        title: 'Test Article',
        updatedBy: {
          id: 2,
          firstname: 'Jane',
          lastname: 'Smith',
          username: 'jsmith',
          email: 'jane@example.com',
          password: '$2b$anotherhashedpassword',
          resetPasswordToken: null,
          blocked: true,
          isActive: false,
        },
      };

      const result = await articleSanitizeHelpers.sanitizeOutput(data, {
        subject: articleModel.uid,
      });

      expect(result.updatedBy).toEqual({
        id: 2,
        firstname: 'Jane',
        lastname: 'Smith',
        username: 'jsmith',
        email: 'jane@example.com',
        isActive: false,
      });
      expect(result.updatedBy.password).toBeUndefined();
      expect(result.updatedBy.resetPasswordToken).toBeUndefined();
      expect(result.updatedBy.blocked).toBeUndefined();
    });
  });
});
